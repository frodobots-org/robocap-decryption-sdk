# frozen_string_literal: true

require 'base64'
require 'json'
require 'pathname'
require 'zlib'
require_relative 'config'
require_relative 'errors'

module RobocapCenc
  module SDK
    # Reading of encrypted Robocap MCAP recordings (spec/mcap-encryption.md).
    #
    # Listing what a file keeps in the clear needs no key. Decryption lives in
    # DecryptMcap.
    module McapEnc
      MAGIC = "\x89MCAP0\r\n".b.freeze
      RECORD_PREFIX_BYTES = 9

      OP_HEADER           = 0x01
      OP_FOOTER           = 0x02
      OP_SCHEMA           = 0x03
      OP_CHANNEL          = 0x04
      OP_MESSAGE          = 0x05
      OP_CHUNK            = 0x06
      OP_MESSAGE_INDEX    = 0x07
      OP_CHUNK_INDEX      = 0x08
      OP_ATTACHMENT       = 0x09
      OP_ATTACHMENT_INDEX = 0x0A
      OP_STATISTICS       = 0x0B
      OP_METADATA         = 0x0C
      OP_METADATA_INDEX   = 0x0D
      OP_SUMMARY_OFFSET   = 0x0E
      OP_DATA_END         = 0x0F

      KEY_RECORD  = 'robocap.encryption'
      AUTH_RECORD = 'robocap.auth'

      # Encrypted chunk envelope: nonce (12) | ciphertext (L) | tag (16) | index count u32 | CRC-32 u32
      SCHEME_V2 = 'robocap-mcap-aes128gcm/1'
      CIPHER_V2 = 'aes-128-gcm'
      NONCE_BYTES = 12
      TAG_BYTES = 16
      ENVELOPE_OVERHEAD_V2 = NONCE_BYTES + TAG_BYTES + 4 + 4

      SUPPORTED_SCHEMES = [SCHEME_V2].freeze

      CHUNK_AAD_LABEL = 'robocap-mcap-chunk'.b.freeze
      TAIL_AAD_LABEL  = 'robocap-mcap-tail'.b.freeze
      AUTH_NONCE = [1, 0].pack('NQ>').freeze

      METADATA_JSON_NAME = 'metadata.json'

      RecordHead = Data.define(:opcode, :offset, :length) do
        def content_offset
          offset + RECORD_PREFIX_BYTES
        end
      end

      McapKeyRecord = Data.define(:scheme, :robocap_id, :key_version, :cek_wrapped_b64) do
        def cek_wrapped
          raw = begin
            Base64.strict_decode64(cek_wrapped_b64)
          rescue ArgumentError
            raise Error.new(
              code: ErrorCode::ERR_MCAP_KEY_RECORD_INVALID,
              message: 'cek_wrapped_b64 is not valid Base64',
            )
          end
          unless raw.bytesize == Config::RSA_2048_CIPHERTEXT_BYTES
            raise Error.new(
              code: ErrorCode::ERR_MCAP_KEY_RECORD_INVALID,
              message: "wrapped CEK has #{raw.bytesize} bytes, expected #{Config::RSA_2048_CIPHERTEXT_BYTES}",
            )
          end
          raw
        end
      end

      AttachmentFields = Data.define(:log_time, :create_time, :name, :media_type, :data_offset, :data_size)

      McapAttachmentInfo = Data.define(:name, :media_type, :size)

      # What an MCAP file keeps in the clear. Nothing here is authenticated.
      McapInfo = Data.define(
        :path, :encrypted, :closed, :header_profile, :header_library,
        :chunks, :encrypted_chunks, :messages,
        :scheme, :robocap_id, :key_version, :cek_wrapped_b64,
        :auth_present, :auth_chunks, :metadata, :attachments, :metadata_json
      ) do
        def to_h(show_wrapped_cek: false)
          out = {
            path: path.to_s,
            encrypted: encrypted,
            closed: closed,
            header: { profile: header_profile, library: header_library },
            chunks: chunks,
            encrypted_chunks: encrypted_chunks,
            messages: messages,
            metadata: metadata,
            attachments: attachments.map { |a| { name: a.name, media_type: a.media_type, size: a.size } },
          }
          if encrypted
            out[:encryption] = {
              scheme: scheme,
              robocap_id: robocap_id,
              key_version: key_version,
              cek_wrapped_b64_length: (cek_wrapped_b64 || '').bytesize,
            }
            out[:encryption][:cek_wrapped_b64] = cek_wrapped_b64 if show_wrapped_cek
            out[:auth] = { present: auth_present, chunks: auth_chunks }
          end
          unless metadata_json.nil?
            out[:metadata_json] = begin
              JSON.parse(metadata_json)
            rescue JSON::ParserError
              nil
            end
          end
          out
        end
      end

      module_function

      def format_error(message)
        Error.new(code: ErrorCode::ERR_MCAP_FORMAT, message: message)
      end

      def crc32(data, crc = 0)
        Zlib.crc32(data, crc) & 0xFFFFFFFF
      end

      def u16(data, pos) = data.unpack1('v', offset: pos)
      def u32(data, pos) = data.unpack1('V', offset: pos)
      def u64(data, pos) = data.unpack1('Q<', offset: pos)

      def string_at(data, pos)
        raise format_error('string length runs past its record') if pos + 4 > data.bytesize

        n = u32(data, pos)
        stop = pos + 4 + n
        raise format_error('string runs past its record') if stop > data.bytesize

        text = data.byteslice(pos + 4, n).dup.force_encoding(Encoding::UTF_8)
        raise format_error('string is not UTF-8') unless text.valid_encoding?

        [text, stop]
      end

      def string_map_at(data, pos)
        raise format_error('map length runs past its record') if pos + 4 > data.bytesize

        n = u32(data, pos)
        pos += 4
        stop = pos + n
        raise format_error('map runs past its record') if stop > data.bytesize

        out = {}
        while pos < stop
          key, pos = string_at(data, pos)
          value, pos = string_at(data, pos)
          out[key] = value
        end
        [out, stop]
      end

      def put_string(text)
        raw = text.b
        [raw.bytesize].pack('V') + raw
      end

      # A whole MCAP record: opcode, u64 length, content.
      def record_bytes(opcode, content)
        [opcode, content.bytesize].pack('CQ<') + content
      end

      # Yields each record head after the magic (or from offset start), up to
      # and including the footer. Without a footer the file was never closed:
      # that raises ERR_MCAP_UNCLOSED, or with unclosed_ok ends at the last
      # whole record.
      def each_record_head(io, file_size, unclosed_ok: false, start: nil)
        if start.nil?
          io.seek(0)
          raise format_error('not an MCAP file') unless io.read(MAGIC.bytesize) == MAGIC

          start = MAGIC.bytesize
        end
        pos = start
        while pos + RECORD_PREFIX_BYTES <= file_size
          io.seek(pos)
          opcode, length = io.read(RECORD_PREFIX_BYTES).unpack('CQ<')
          body = pos + RECORD_PREFIX_BYTES
          if body + length > file_size
            return if unclosed_ok

            raise Error.new(
              code: ErrorCode::ERR_MCAP_UNCLOSED,
              message: "record at offset #{pos} is cut off: the file was not closed",
            )
          end
          yield RecordHead.new(opcode: opcode, offset: pos, length: length)
          return if opcode == OP_FOOTER

          pos = body + length
        end
        return if unclosed_ok

        raise Error.new(
          code: ErrorCode::ERR_MCAP_UNCLOSED,
          message: 'no footer: the file was not closed; let the device repair it first',
        )
      end

      def read_content(io, head)
        io.seek(head.content_offset)
        data = head.length.zero? ? ''.b : io.read(head.length)
        raise format_error("record at offset #{head.offset} is cut off") unless data && data.bytesize == head.length

        data
      end

      def metadata_name(content)
        string_at(content, 0).first
      end

      def parse_key_record(values)
        scheme = values.fetch('scheme', '')
        unless SUPPORTED_SCHEMES.include?(scheme)
          raise Error.new(
            code: ErrorCode::ERR_MCAP_SCHEME_UNSUPPORTED,
            message: "unsupported MCAP encryption scheme #{scheme.inspect}",
          )
        end
        robocap_id = values.fetch('robocap_id', '').strip
        unless robocap_id.match?(Config::CUSTOMER_ID_PATTERN)
          raise Error.new(
            code: ErrorCode::ERR_MCAP_KEY_RECORD_INVALID,
            message: "robocap_id #{robocap_id.inspect} is missing or invalid",
          )
        end
        wrapped = values.fetch('cek_wrapped_b64', '')
        if wrapped.empty?
          raise Error.new(
            code: ErrorCode::ERR_MCAP_KEY_RECORD_INVALID,
            message: 'cek_wrapped_b64 is missing',
          )
        end
        McapKeyRecord.new(
          scheme: scheme,
          robocap_id: robocap_id,
          key_version: values.fetch('key_version', ''),
          cek_wrapped_b64: wrapped,
        )
      end

      # The robocap.encryption record, or nil for a plain MCAP.
      def find_key_record(io, file_size, unclosed_ok: false)
        each_record_head(io, file_size, unclosed_ok: unclosed_ok) do |head|
          next unless head.opcode == OP_METADATA

          content = read_content(io, head)
          name, pos = string_at(content, 0)
          next unless name == KEY_RECORD

          values, = string_map_at(content, pos)
          return parse_key_record(values)
        end
        nil
      end

      # robocap.encryption of a closed encrypted MCAP; ERR_MCAP_NOT_ENCRYPTED for a plain one.
      def load_key_record(path)
        path = Pathname(path)
        key_record = path.open('rb') { |f| find_key_record(f, path.size) }
        if key_record.nil?
          raise Error.new(
            code: ErrorCode::ERR_MCAP_NOT_ENCRYPTED,
            message: "not an encrypted MCAP (no #{KEY_RECORD} record): #{path.basename}",
          )
        end
        key_record
      end

      # True when the file is an MCAP that carries robocap.encryption. The
      # device writes the key record right after the Header, so only the
      # first records are read.
      def encrypted?(path)
        path = Pathname(path)
        path.open('rb') do |f|
          index = 0
          each_record_head(f, path.size, unclosed_ok: true) do |head|
            return false if index >= 4

            index += 1
            next unless head.opcode == OP_METADATA
            return true if metadata_name(read_content(f, head)) == KEY_RECORD
          end
        end
        false
      rescue SystemCallError, IOError, Error, ArgumentError, TypeError
        false
      end

      def chunk_nonce(seq)
        [0, seq].pack('NQ>')
      end

      def chunk_aad(seq, start, stop, uncompressed, index_count, description_digest, index_records)
        CHUNK_AAD_LABEL + [seq].pack('Q>') + [start, stop, uncompressed, index_count].pack('Q<Q<Q<V') +
          description_digest + index_records
      end

      def tail_aad(description_digest, chunk_count, tags_digest, closing_records)
        TAIL_AAD_LABEL + description_digest + [chunk_count].pack('Q<') + tags_digest + closing_records
      end

      def parse_attachment(content)
        raise format_error('attachment record is too short') if content.bytesize < 16

        log_time, create_time = content.unpack('Q<Q<')
        name, pos = string_at(content, 16)
        media_type, pos = string_at(content, pos)
        raise format_error('attachment data length runs past its record') if pos + 8 > content.bytesize

        size = u64(content, pos)
        raise format_error('attachment data runs past its record') if pos + 8 + size > content.bytesize

        AttachmentFields.new(
          log_time: log_time, create_time: create_time, name: name,
          media_type: media_type, data_offset: pos + 8, data_size: size,
        )
      end

      # metadata.json of a file repaired at boot says so; this claim is not authenticated.
      def repaired_metadata_json?(content)
        fields = begin
          parse_attachment(content)
        rescue Error
          return false
        end
        return false unless fields.name == METADATA_JSON_NAME

        meta = JSON.parse(content.byteslice(fields.data_offset, fields.data_size))
        repair = meta.dig('supplemental', 'robocap', 'repair')
        repair.is_a?(Hash) && repair['interrupted'] ? true : false
      rescue JSON::ParserError, TypeError
        false
      end

      # Lists the clear parts of an MCAP (encrypted or not) without any key.
      # Also reads an unrepaired .mcap.part up to its last whole record. No
      # authentication happens here.
      def info(path)
        path = Pathname(path)
        header = nil
        key_values = nil
        auth_values = nil
        metadata = {}
        attachments = []
        metadata_json = nil
        chunks = encrypted_chunks = messages = 0
        closed = false

        path.open('rb') do |f|
          each_record_head(f, path.size, unclosed_ok: true) do |head|
            case head.opcode
            when OP_HEADER
              content = read_content(f, head)
              profile, pos = string_at(content, 0)
              library, = string_at(content, pos)
              header = [profile, library]
            when OP_METADATA
              content = read_content(f, head)
              name, pos = string_at(content, 0)
              values, = string_map_at(content, pos)
              case name
              when KEY_RECORD then key_values = values
              when AUTH_RECORD then auth_values = values
              else metadata[name] = values
              end
            when OP_ATTACHMENT
              content = read_content(f, head)
              fields = parse_attachment(content)
              attachments << McapAttachmentInfo.new(name: fields.name, media_type: fields.media_type,
                                                    size: fields.data_size)
              if fields.name == METADATA_JSON_NAME && metadata_json.nil?
                metadata_json = content.byteslice(fields.data_offset, fields.data_size)
              end
            when OP_CHUNK
              chunks += 1
              f.seek(head.content_offset)
              prefix = f.read([head.length, 28 + 4 + 64].min) || ''.b
              compression, = string_at(prefix, 28)
              encrypted_chunks += 1 if compression == CIPHER_V2
            when OP_MESSAGE_INDEX
              f.seek(head.content_offset)
              prefix = f.read([head.length, 6].min) || ''.b
              messages += u32(prefix, 2) / 16 if prefix.bytesize == 6
            when OP_FOOTER
              closed = true
            end
          end
        end
        raise format_error('no MCAP header') if header.nil?

        McapInfo.new(
          path: path,
          encrypted: !key_values.nil?,
          closed: closed,
          header_profile: header[0],
          header_library: header[1],
          chunks: chunks,
          encrypted_chunks: encrypted_chunks,
          messages: messages,
          scheme: key_values&.fetch('scheme', nil),
          robocap_id: key_values&.fetch('robocap_id', nil),
          key_version: key_values&.fetch('key_version', nil),
          cek_wrapped_b64: key_values && key_values.fetch('cek_wrapped_b64', ''),
          auth_present: !auth_values.nil?,
          auth_chunks: auth_values&.fetch('chunks', nil),
          metadata: metadata,
          attachments: attachments,
          metadata_json: metadata_json,
        )
      end
    end
  end
end
