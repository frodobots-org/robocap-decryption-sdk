# frozen_string_literal: true

require 'digest'
require 'fileutils'
require 'openssl'
require 'pathname'
require 'securerandom'
require_relative 'config'
require_relative 'errors'
require_relative 'key_vault'
require_relative 'mcap_enc'
require_relative 'ownership'
require_relative 'vault_layout'

module RobocapCenc
  module SDK
    # How much of a decrypted file the GCM tags vouched for.
    module McapVerification
      # Data, descriptions, closing metadata and the set of chunks.
      AUTHENTICATED = 'authenticated'
      # Chunks and descriptions; metadata.json, robocap and missing tail chunks are not.
      REPAIRED = 'repaired'
      # No robocap.auth, decrypted on request: same coverage as REPAIRED.
      TAIL_UNAUTHENTICATED = 'tail_unauthenticated'

      TEXT = {
        AUTHENTICATED => 'authenticated: data, descriptions, metadata and the set of chunks',
        REPAIRED => 'repaired file: chunks and descriptions authenticated; metadata.json, ' \
                    'robocap and whether chunks are missing at the end are not',
        TAIL_UNAUTHENTICATED => 'no robocap.auth: chunks and descriptions authenticated; ' \
                                'metadata.json, robocap and completeness are not',
      }.freeze

      module_function

      def describe(verification)
        TEXT.fetch(verification)
      end
    end

    McapStreamResult = Data.define(:scheme, :chunks, :skipped_chunks, :messages, :verification,
                                   :skipped_details) do
      def complete?
        skipped_chunks.zero?
      end
    end

    DecryptMcapResult = Data.define(
      :output_path, :customer_id, :rsa_key_version, :key_version, :scheme,
      :chunks, :skipped_chunks, :messages, :verification, :skipped_details
    ) do
      def complete?
        skipped_chunks.zero?
      end

      def verification_text
        text = McapVerification.describe(verification)
        return text if skipped_chunks.zero?

        "INCOMPLETE OUTPUT: #{skipped_chunks} chunk(s) failed and were left out (file as recorded: #{text})"
      end
    end

    # Decrypt and authenticate encrypted Robocap MCAP recordings
    # (spec/mcap-encryption.md). The file is read one record at a time and
    # written to a temporary file next to the output, which only takes the
    # output name once every check has passed.
    module DecryptMcap
      include McapEnc

      class GcmAuthError < StandardError; end

      class ChunkFailure < StandardError
        attr_reader :code

        def initialize(code, message)
          @code = code
          super(message)
        end
      end

      # Output file with its running offset and data-section CRC.
      class Output
        attr_reader :position
        attr_accessor :data_crc

        def initialize(io)
          @io = io
          @position = 0
          @data_crc = 0
        end

        def raw(data)
          @io.write(data)
          @position += data.bytesize
        end

        def emit(rec)
          at = @position
          raw(rec)
          @data_crc = McapEnc.crc32(rec, @data_crc)
          at
        end
      end

      module_function

      def gcm_open(cek, nonce, ciphertext_and_tag, aad)
        raise GcmAuthError, 'GCM authentication failed' if ciphertext_and_tag.bytesize < TAG_BYTES

        cipher = OpenSSL::Cipher.new('aes-128-gcm').decrypt
        cipher.key = cek
        cipher.iv = nonce
        cipher.auth_tag = ciphertext_and_tag.byteslice(-TAG_BYTES, TAG_BYTES)
        cipher.auth_data = aad
        body = ciphertext_and_tag.byteslice(0, ciphertext_and_tag.bytesize - TAG_BYTES)
        out = body.empty? ? ''.b : cipher.update(body)
        out + cipher.final
      rescue OpenSSL::Cipher::CipherError
        raise GcmAuthError, 'GCM authentication failed'
      end

      # The Message Index records must describe exactly the messages of the chunk.
      def check_messages(plain, indexes, seq)
        messages = {}
        p = 0
        while p < plain.bytesize
          if p + 9 > plain.bytesize || plain.getbyte(p) != OP_MESSAGE
            raise ChunkFailure.new(ErrorCode::ERR_MCAP_INDEX_MISMATCH,
                                   "chunk #{seq}: no message record at offset #{p}")
          end
          length = McapEnc.u64(plain, p + 1)
          if length < 22 || p + 9 + length > plain.bytesize
            raise ChunkFailure.new(ErrorCode::ERR_MCAP_INDEX_MISMATCH,
                                   "chunk #{seq}: message at offset #{p} is malformed")
          end
          messages[p] = [McapEnc.u16(plain, p + 9), McapEnc.u64(plain, p + 15)]
          p += 9 + length
        end
        listed = 0
        indexes.each do |content|
          channel = McapEnc.u16(content, 0)
          entries = McapEnc.u32(content, 2)
          (entries / 16).times do |e|
            log_time, offset = content.unpack('Q<Q<', offset: 6 + (16 * e))
            unless messages[offset] == [channel, log_time]
              raise ChunkFailure.new(ErrorCode::ERR_MCAP_INDEX_MISMATCH,
                                     "chunk #{seq}: message index of channel #{channel} does not match the chunk")
            end
            listed += 1
          end
        end
        return if listed == messages.size

        raise ChunkFailure.new(ErrorCode::ERR_MCAP_INDEX_MISMATCH,
                               "chunk #{seq}: #{messages.size} messages, #{listed} indexed")
      end

      # [start, end, plain_crc, plain] of one encrypted chunk.
      def open_chunk(content, indexes, seq, scheme:, cek:, description_digest:)
        damaged = ErrorCode::ERR_MCAP_CHUNK_DAMAGED
        raise ChunkFailure.new(damaged, "chunk #{seq}: record too short") if content.bytesize < 32

        start, stop, uncompressed, plain_crc = content.unpack('Q<Q<Q<V')
        begin
          compression, p = McapEnc.string_at(content, 28)
        rescue Error => e
          raise ChunkFailure.new(damaged, "chunk #{seq}: #{e.to_h[:message]}")
        end
        raise ChunkFailure.new(damaged, "chunk #{seq}: record too short") if p + 8 > content.bytesize

        records_size = McapEnc.u64(content, p)
        env = content.byteslice(p + 8, records_size) || ''.b

        unless compression == CIPHER_V2
          raise ChunkFailure.new(damaged, "chunk #{seq}: compression #{compression.inspect} does not match #{scheme}")
        end
        if records_size != uncompressed + ENVELOPE_OVERHEAD_V2 || env.bytesize != records_size
          raise ChunkFailure.new(damaged, "chunk #{seq}: envelope size does not match")
        end

        count_at = records_size - 8
        unless McapEnc.crc32(env.byteslice(0, count_at + 4)) == McapEnc.u32(env, count_at + 4)
          raise ChunkFailure.new(damaged, "chunk #{seq}: envelope CRC mismatch (damaged)")
        end
        unless McapEnc.u32(env, count_at) == indexes.size
          raise ChunkFailure.new(damaged,
                                 "chunk #{seq}: #{McapEnc.u32(env, count_at)} message indexes expected, " \
                                 "#{indexes.size} found")
        end

        unless env.byteslice(0, NONCE_BYTES) == McapEnc.chunk_nonce(seq)
          found = env.unpack1('Q>', offset: 4)
          raise ChunkFailure.new(ErrorCode::ERR_MCAP_CHUNK_SEQUENCE,
                                 "chunk #{seq}: it says it is chunk #{found}: chunks missing or out of order")
        end
        aad = McapEnc.chunk_aad(seq, start, stop, uncompressed, indexes.size, description_digest,
                                indexes.map { |c| McapEnc.record_bytes(OP_MESSAGE_INDEX, c) }.join.b)
        begin
          plain = gcm_open(cek, env.byteslice(0, NONCE_BYTES),
                           env.byteslice(NONCE_BYTES, uncompressed + TAG_BYTES), aad)
        rescue GcmAuthError
          raise ChunkFailure.new(ErrorCode::ERR_MCAP_CHUNK_AUTH,
                                 "chunk #{seq}: authentication failed: the chunk, its message indexes or a " \
                                 'description record (header, key record, schema, channel) was changed')
        end
        plain_crc = McapEnc.crc32(plain)
        check_messages(plain, indexes, seq)
        [start, stop, plain_crc, plain]
      end

      # The recorded GCM tag of a chunk, as robocap.auth covers it; '' when unreadable.
      def chunk_tag(content)
        return ''.b if content.bytesize < 32

        uncompressed = McapEnc.u64(content, 16)
        _, p = McapEnc.string_at(content, 28)
        return ''.b if p + 8 > content.bytesize

        records_size = McapEnc.u64(content, p)
        env_start = p + 8
        return ''.b if records_size < ENVELOPE_OVERHEAD_V2 || env_start + records_size > content.bytesize

        tag_at = env_start + NONCE_BYTES + uncompressed
        return ''.b if tag_at + TAG_BYTES > env_start + records_size

        content.byteslice(tag_at, TAG_BYTES)
      rescue Error
        ''.b
      end

      # Decrypt src_path into io with a known CEK, checking every
      # authentication. The output is the standard MCAP the device would have
      # written without a key.
      def decrypt_stream(src_path, io, cek, key_record, skip_bad: false, allow_unauthenticated_tail: false)
        src_path = Pathname(src_path)
        unless cek.bytesize == Config::CEK_BYTES
          raise Error.new(code: ErrorCode::ERR_CENC_CEKA_LENGTH, message: "CEK must be #{Config::CEK_BYTES} bytes")
        end

        out = Output.new(io)
        state = {
          schemas: [], channels: [], chunk_indexes: [], attachment_indexes: [], metadata_indexes: [],
          channel_counts: Hash.new(0), message_count: 0, start_time: nil, end_time: nil,
        }
        seq = 0
        skipped = 0
        skipped_details = []
        tags = ''.b
        closing = ''.b
        description = nil
        auth_checked = false
        repaired = false
        pending_chunk = nil
        pending_indexes = []
        data_end_next = nil

        finish_chunk = lambda do
          content = pending_chunk
          indexes = pending_indexes
          pending_chunk = nil
          pending_indexes = []
          tags << chunk_tag(content)
          begin
            start, stop, plain_crc, plain = open_chunk(
              content, indexes, seq,
              scheme: key_record.scheme, cek: cek, description_digest: description.digest,
            )
          rescue ChunkFailure => e
            raise Error.new(code: e.code, message: e.message) unless skip_bad

            skipped_details << e.message
            skipped += 1
            seq += 1
            next
          end
          seq += 1
          chunk = [start, stop, plain.bytesize, plain_crc].pack('Q<Q<Q<V') + McapEnc.put_string('') +
                  [plain.bytesize].pack('Q<') + plain
          chunk_rec = McapEnc.record_bytes(OP_CHUNK, chunk)
          chunk_at = out.emit(chunk_rec)
          index_offsets = {}
          index_bytes = 0
          indexes.each do |content_i|
            rec = McapEnc.record_bytes(OP_MESSAGE_INDEX, content_i)
            channel = McapEnc.u16(content_i, 0)
            index_offsets[channel] = out.emit(rec)
            index_bytes += rec.bytesize
            (McapEnc.u32(content_i, 2) / 16).times do |e|
              log_time = McapEnc.u64(content_i, 6 + (16 * e))
              state[:channel_counts][channel] += 1
              state[:message_count] += 1
              state[:start_time] = state[:start_time].nil? ? log_time : [state[:start_time], log_time].min
              state[:end_time] = state[:end_time].nil? ? log_time : [state[:end_time], log_time].max
            end
          end
          state[:chunk_indexes] << [start, stop, chunk_at, chunk_rec.bytesize, index_offsets, index_bytes,
                                    plain.bytesize]
        end

        src_path.open('rb') do |f|
          first = true
          McapEnc.each_record_head(f, src_path.size) do |head|
            if first
              first = false
              raise Error.new(code: ErrorCode::ERR_MCAP_FORMAT, message: 'no MCAP header') unless head.opcode == OP_HEADER

              header = McapEnc.record_bytes(OP_HEADER, McapEnc.read_content(f, head))
              out.raw(MAGIC)
              out.raw(header)
              out.data_crc = McapEnc.crc32(MAGIC + header)
              # Header, key record, Schemas, Channels, in file order.
              description = Digest::SHA256.new
              description.update(header)
              next
            end

            opcode = head.opcode
            if opcode == OP_MESSAGE_INDEX
              if pending_chunk.nil?
                raise Error.new(code: ErrorCode::ERR_MCAP_FORMAT, message: 'message index without its chunk')
              end

              pending_indexes << McapEnc.read_content(f, head)
              next
            end
            finish_chunk.call unless pending_chunk.nil?
            if opcode == OP_DATA_END
              data_end_next = head.offset + McapEnc::RECORD_PREFIX_BYTES + head.length
              break
            end

            if auth_checked
              # The device writes robocap.auth last, right before Data End.
              # Anything after it is covered by no tag and must not reach an
              # output reported as authenticated.
              raise Error.new(
                code: ErrorCode::ERR_MCAP_TAIL_AUTH,
                message: "record #{opcode} at offset #{head.offset} follows robocap.auth: " \
                         'records after the authentication record are not authenticated',
              )
            end

            content = McapEnc.read_content(f, head)
            case opcode
            when OP_SCHEMA, OP_CHANNEL
              rec = McapEnc.record_bytes(opcode, content)
              state[opcode == OP_SCHEMA ? :schemas : :channels] << rec
              description.update(rec)
              out.emit(rec)
            when OP_METADATA
              name, p = McapEnc.string_at(content, 0)
              rec = McapEnc.record_bytes(opcode, content)
              if name == KEY_RECORD
                description.update(rec)
                next
              end
              if name == AUTH_RECORD
                values, = McapEnc.string_map_at(content, p)
                chunk_count = tags.bytesize / TAG_BYTES
                unless values['chunks'] == chunk_count.to_s
                  raise Error.new(
                    code: ErrorCode::ERR_MCAP_TAIL_AUTH,
                    message: "robocap.auth counts #{values['chunks']} chunks, the file has #{chunk_count}: " \
                             'chunks removed or added',
                  )
                end
                aad = McapEnc.tail_aad(description.digest, chunk_count, Digest::SHA256.digest(tags), closing)
                tag_hex = values.fetch('tag', '')
                begin
                  raise GcmAuthError unless tag_hex.match?(/\A[0-9a-fA-F]{32}\z/)

                  gcm_open(cek, AUTH_NONCE, [tag_hex].pack('H*'), aad)
                rescue GcmAuthError
                  raise Error.new(
                    code: ErrorCode::ERR_MCAP_TAIL_AUTH,
                    message: 'robocap.auth does not hold: metadata.json, robocap or the set of chunks was changed',
                  )
                end
                auth_checked = true
                next
              end
              closing << rec
              state[:metadata_indexes] << [out.emit(rec), rec.bytesize, name]
            when OP_ATTACHMENT
              rec = McapEnc.record_bytes(opcode, content)
              closing << rec
              repaired ||= McapEnc.repaired_metadata_json?(content)
              fields = McapEnc.parse_attachment(content)
              state[:attachment_indexes] << [out.emit(rec), rec.bytesize, fields.log_time, fields.create_time,
                                             fields.data_size, fields.name, fields.media_type]
            when OP_CHUNK
              pending_chunk = content
            when OP_FOOTER
              raise Error.new(code: ErrorCode::ERR_MCAP_FORMAT, message: 'footer before data end')
            else
              raise Error.new(code: ErrorCode::ERR_MCAP_FORMAT,
                              message: "unexpected record #{opcode} in the data section")
            end
          end
          raise Error.new(code: ErrorCode::ERR_MCAP_FORMAT, message: 'no MCAP header') if first

          finish_chunk.call unless pending_chunk.nil?
          # What follows Data End is the old summary: it is rebuilt, but the file must have been
          # closed, so read on to the footer (ERR_MCAP_UNCLOSED when there is none).
          if data_end_next
            McapEnc.each_record_head(f, src_path.size, start: data_end_next) { |_| nil }
          else
            raise Error.new(code: ErrorCode::ERR_MCAP_FORMAT, message: 'no data end record')
          end
        end

        if skipped.positive? && state[:chunk_indexes].empty?
          raise Error.new(code: ErrorCode::ERR_MCAP_NO_CHUNK_DECRYPTED, message: 'no chunk could be decrypted')
        end

        verification =
          if auth_checked then McapVerification::AUTHENTICATED
          elsif repaired then McapVerification::REPAIRED
          elsif allow_unauthenticated_tail then McapVerification::TAIL_UNAUTHENTICATED
          else
            raise Error.new(code: ErrorCode::ERR_MCAP_TAIL_MISSING,
                            message: 'no robocap.auth and not a repaired file: cut short or changed')
          end

        out.raw(McapEnc.record_bytes(OP_DATA_END, [out.data_crc].pack('V')))
        write_summary(out, state)
        McapStreamResult.new(
          scheme: key_record.scheme, chunks: state[:chunk_indexes].size, skipped_chunks: skipped,
          messages: state[:message_count], verification: verification, skipped_details: skipped_details,
        )
      end

      # Summary, Summary Offsets, Footer and closing magic, as the device writes them.
      def write_summary(out, state)
        counts = state[:channel_counts].sort.map { |c, n| [c, n].pack('vQ<') }.join.b
        stats = [
          state[:message_count], state[:schemas].size, state[:channels].size,
          state[:attachment_indexes].size, state[:metadata_indexes].size, state[:chunk_indexes].size,
          state[:start_time] || 0, state[:end_time] || 0
        ].pack('Q<vVVVVQ<Q<')
        stats += [counts.bytesize].pack('V') + counts

        chunk_records = state[:chunk_indexes].map do |start, stop, at, length, offsets, index_bytes, plain_size|
          packed = offsets.sort.map { |c, o| [c, o].pack('vQ<') }.join.b
          McapEnc.record_bytes(
            OP_CHUNK_INDEX,
            [start, stop, at, length].pack('Q<Q<Q<Q<') + [packed.bytesize].pack('V') + packed +
              [index_bytes].pack('Q<') + McapEnc.put_string('') + [plain_size, plain_size].pack('Q<Q<'),
          )
        end
        attachment_records = state[:attachment_indexes].map do |at, length, log_time, create_time, size, name, media|
          McapEnc.record_bytes(
            OP_ATTACHMENT_INDEX,
            [at, length, log_time, create_time, size].pack('Q<Q<Q<Q<Q<') + McapEnc.put_string(name) +
              McapEnc.put_string(media),
          )
        end
        metadata_records = state[:metadata_indexes].map do |at, length, name|
          McapEnc.record_bytes(OP_METADATA_INDEX, [at, length].pack('Q<Q<') + McapEnc.put_string(name))
        end

        summary_start = out.position
        summary = ''.b
        offsets = ''.b
        [
          [OP_SCHEMA, state[:schemas]],
          [OP_CHANNEL, state[:channels]],
          [OP_STATISTICS, [McapEnc.record_bytes(OP_STATISTICS, stats)]],
          [OP_CHUNK_INDEX, chunk_records],
          [OP_ATTACHMENT_INDEX, attachment_records],
          [OP_METADATA_INDEX, metadata_records],
        ].each do |opcode, group|
          next if group.empty?

          group_start = summary_start + summary.bytesize
          group.each { |rec| summary << rec }
          offsets << McapEnc.record_bytes(
            OP_SUMMARY_OFFSET,
            [opcode, group_start, summary_start + summary.bytesize - group_start].pack('CQ<Q<'),
          )
        end
        summary_offset_start = summary_start + summary.bytesize
        summary << offsets
        footer = [OP_FOOTER, 8 + 8 + 4].pack('CQ<') + [summary_start, summary_offset_start].pack('Q<Q<')
        footer += [McapEnc.crc32(footer, McapEnc.crc32(summary))].pack('V')
        out.raw(summary + footer + MAGIC)
      end

      # Bind decryption to one device: the session id must equal robocap_id.
      def verify_session_device_id(session_device_id, key_record)
        sid = session_device_id.to_s.strip
        return if !sid.empty? && sid.match?(Config::CUSTOMER_ID_PATTERN) && sid == key_record.robocap_id

        raise Error.new(
          code: ErrorCode::ERR_DEVICE_BINDING_MISMATCH,
          message: 'Session device id does not match the MCAP robocap_id',
        )
      end

      # Decrypt one encrypted MCAP with the vault keys of its robocap_id. The
      # CEK is unwrapped by trying each 2048-bit key version, as for CENC MP4.
      def call(mcap_path:, user_private_pem:, output_dir:, sdk_root: nil, session_device_id: nil,
               skip_bad: false, allow_unauthenticated_tail: false)
        mcap_path = Pathname(mcap_path)
        output_dir = Pathname(output_dir)
        key_record = mcap_path.open('rb') { |f| McapEnc.find_key_record(f, mcap_path.size) }
        if key_record.nil?
          raise Error.new(
            code: ErrorCode::ERR_MCAP_NOT_ENCRYPTED,
            message: "not an encrypted MCAP (no #{KEY_RECORD} record): #{mcap_path.basename}",
          )
        end
        verify_session_device_id(session_device_id, key_record) unless session_device_id.nil?

        customer_id = key_record.robocap_id
        vault = KeyVault.new(Pathname(sdk_root || Config.default_sdk_root))
        unless vault.exists_customer?(customer_id)
          raise Error.new(code: ErrorCode::ERR_CUSTOMER_NOT_FOUND, message: "Customer not found in vault: #{customer_id}")
        end

        Ownership.verify(customer_id: customer_id, user_private_pem: user_private_pem, key_vault: vault)
        trial = vault.trial_unwrap_cek(customer_id, key_record.cek_wrapped)

        VaultLayout.ensure_private_dir(output_dir)
        out_path = output_dir.join(mcap_path.basename)
        if out_path.expand_path == mcap_path.expand_path
          raise Error.new(code: ErrorCode::ERR_VAULT_IO, message: 'Output would overwrite the input file',
                          detail: { path: out_path.to_s })
        end

        tmp_path = output_dir.join(".tmp_#{SecureRandom.hex(8)}.mcap")
        stream = nil
        begin
          File.open(tmp_path, File::WRONLY | File::CREAT | File::EXCL | File::BINARY, 0o600) do |io|
            stream = decrypt_stream(mcap_path, io, trial.cek, key_record,
                                    skip_bad: skip_bad, allow_unauthenticated_tail: allow_unauthenticated_tail)
          end
          File.rename(tmp_path, out_path)
        rescue Exception # rubocop:disable Lint/RescueException
          FileUtils.rm_f(tmp_path)
          raise
        end

        DecryptMcapResult.new(
          output_path: out_path, customer_id: customer_id, rsa_key_version: trial.rsa_key_version,
          key_version: key_record.key_version, scheme: stream.scheme, chunks: stream.chunks,
          skipped_chunks: stream.skipped_chunks, messages: stream.messages,
          verification: stream.verification, skipped_details: stream.skipped_details,
        )
      end
    end
  end
end
