# frozen_string_literal: true

require_relative '../test_helper'
require_relative '../helpers'

# Encrypted MCAP decrypt and verification against the shared
# test-vectors/mcap fixtures (the same manifest the Python SDK runs).
class TestMcapDecrypt < Minitest::Test
  include TestHelpers

  MCAP_DIR = TEST_VECTORS_DIR.join('mcap')
  MANIFEST = JSON.parse(MCAP_DIR.join('manifest.json').read)
  ROBOCAP_ID = MANIFEST.fetch('robocap_id')
  OTHER_KEY_DIR = TEST_VECTORS_DIR.join('keys', 'frodobot_123_v3')
  SDK = RobocapCenc::SDK

  def setup
    @tmp = Pathname(Dir.mktmpdir('robocap-mcap-'))
    @vault = @tmp.join('vault')
    import_key_dir(@vault, 1, OTHER_KEY_DIR)
    import_key_dir(@vault, 2, TEST_VECTORS_DIR.join(MANIFEST.fetch('public_key')).dirname)
    @user_pem = TEST_VECTORS_DIR.join(MANIFEST.fetch('user_private_key')).binread
  end

  def teardown
    FileUtils.remove_entry(@tmp) if @tmp&.directory?
  end

  def import_key_dir(root, version, key_dir)
    SDK.import_rsa_key_version(
      customer_id: ROBOCAP_ID,
      public_pem: key_dir.join('rsa_public_spki.pem').binread,
      private_pem: key_dir.join('rsa_private_pkcs8.pem').binread,
      meta: SDK::RsaKeyMeta.new(rsa_key_version: version, effective_at: Time.utc(2026, 1, 1),
                                device_id: ROBOCAP_ID, rsa_bits: 2048),
      sdk_root: root,
    )
  end

  def decrypt(file, out_dir, **opts)
    SDK.decrypt_mcap(mcap_path: MCAP_DIR.join(file), user_private_pem: @user_pem, output_dir: out_dir,
                     sdk_root: @vault, **opts)
  end

  MANIFEST.fetch('cases').each_with_index do |c, i|
    opts = c.fetch('options').transform_keys(&:to_sym)
    label = "#{c['file']}_#{opts.keys.sort.join('_')}".gsub(/[^A-Za-z0-9]+/, '_')
    define_method("test_manifest_#{i}_#{label}") do
      out_dir = @tmp.join("out#{i}")
      src_name = File.basename(c['file'])
      if c['expect'] == 'error'
        err = assert_raises(SDK::Error) { decrypt(c['file'], out_dir, **opts) }
        assert_equal c['error'], SDK::ErrorCode.name_for(err.code), err.message
        refute out_dir.join(src_name).exist?
        assert_empty Dir.glob(out_dir.join('.tmp_*').to_s), 'temporary output left behind'
      else
        r = decrypt(c['file'], out_dir, **opts)
        assert_equal out_dir.join(src_name), r.output_path
        assert_equal MCAP_DIR.join(c['plain']).binread, r.output_path.binread, 'output differs from the plain twin'
        assert_equal c['verification'], r.verification
        assert_equal ROBOCAP_ID, r.customer_id
        assert_equal MANIFEST['key_version'], r.key_version
        assert_equal 2, r.rsa_key_version
        c['expected'].each { |k, v| assert_equal v, r.public_send(k), k }
        assert_equal r.skipped_chunks.zero?, r.complete?
        assert_empty Dir.glob(out_dir.join('.tmp_*').to_s)
      end
    end
  end

  def test_skip_bad_reports_incomplete_output
    r = decrypt('tampered/chunk_ciphertext_changed.mcap', @tmp.join('out'), skip_bad: true)
    refute r.complete?
    assert_includes r.skipped_details.first, 'chunk 1'
    assert r.verification_text.start_with?('INCOMPLETE OUTPUT: 1 chunk(s)')
  end

  def test_wrong_user_private_key_fails_ownership
    _, stranger = generate_rsa_keypair
    err = assert_raises(SDK::Error) do
      SDK.decrypt_mcap(mcap_path: MCAP_DIR.join('closed.mcap'), user_private_pem: stranger,
                       output_dir: @tmp.join('out'), sdk_root: @vault)
    end
    assert_equal SDK::ErrorCode::ERR_KEY_OWNERSHIP_FAILED, err.code
  end

  def test_vault_without_the_file_key_fails_trial_unwrap
    root = @tmp.join('other-vault')
    import_key_dir(root, 1, OTHER_KEY_DIR)
    err = assert_raises(SDK::Error) do
      SDK.decrypt_mcap(mcap_path: MCAP_DIR.join('closed.mcap'),
                       user_private_pem: OTHER_KEY_DIR.join('user_private.pem').binread,
                       output_dir: @tmp.join('out'), sdk_root: root)
    end
    assert_equal SDK::ErrorCode::ERR_CENC_CEKA_TRIAL_FAILED, err.code
  end

  def test_unknown_robocap_id_is_customer_not_found
    err = assert_raises(SDK::Error) do
      SDK.decrypt_mcap(mcap_path: MCAP_DIR.join('closed.mcap'), user_private_pem: @user_pem,
                       output_dir: @tmp.join('out'), sdk_root: @tmp.join('empty'))
    end
    assert_equal SDK::ErrorCode::ERR_CUSTOMER_NOT_FOUND, err.code
  end

  def test_session_device_binding
    r = decrypt('closed.mcap', @tmp.join('a'), session_device_id: " #{ROBOCAP_ID} ")
    assert_equal SDK::McapVerification::AUTHENTICATED, r.verification
    err = assert_raises(SDK::Error) { decrypt('closed.mcap', @tmp.join('b'), session_device_id: 'another') }
    assert_equal SDK::ErrorCode::ERR_DEVICE_BINDING_MISMATCH, err.code
  end

  def test_refuses_to_overwrite_input
    src = @tmp.join('closed.mcap')
    FileUtils.cp(MCAP_DIR.join('closed.mcap'), src)
    err = assert_raises(SDK::Error) do
      SDK.decrypt_mcap(mcap_path: src, user_private_pem: @user_pem, output_dir: @tmp, sdk_root: @vault)
    end
    assert_equal SDK::ErrorCode::ERR_VAULT_IO, err.code
    assert_equal MCAP_DIR.join('closed.mcap').binread, src.binread
  end

  def test_mcap_info_needs_no_key
    info = SDK.mcap_info(MCAP_DIR.join('closed.mcap'))
    assert info.encrypted
    assert info.closed
    assert_equal 'robocap-mcap-aes128gcm/1', info.scheme
    assert_equal ROBOCAP_ID, info.robocap_id
    assert_equal MANIFEST['key_version'], info.key_version
    assert info.auth_present
    assert_equal '4', info.auth_chunks
    assert_equal [4, 4, 24], [info.chunks, info.encrypted_chunks, info.messages]
    assert_equal '1', info.metadata['robocap']['segment']
    assert_equal 'fixture', JSON.parse(info.metadata_json)['recording_metadata']['task']
    h = info.to_h
    refute h[:encryption].key?(:cek_wrapped_b64)
    assert_equal 344, h[:encryption][:cek_wrapped_b64_length]
    assert_equal info.cek_wrapped_b64, info.to_h(show_wrapped_cek: true)[:encryption][:cek_wrapped_b64]
  end

  def test_mcap_info_plain_and_unclosed
    plain = SDK.mcap_info(MCAP_DIR.join('plain.mcap'))
    refute plain.encrypted
    assert plain.closed
    refute plain.to_h.key?(:encryption)
    unclosed = SDK.mcap_info(MCAP_DIR.join('tampered/unclosed.mcap'))
    assert unclosed.encrypted
    refute unclosed.closed
  end

  def test_mcap_encrypted_probe
    assert SDK.mcap_encrypted?(MCAP_DIR.join('closed.mcap'))
    assert SDK.mcap_encrypted?(MCAP_DIR.join('tampered/unknown_scheme.mcap'))
    refute SDK.mcap_encrypted?(MCAP_DIR.join('plain.mcap'))
    junk = @tmp.join('junk.mcap')
    junk.binwrite('not an mcap')
    refute SDK.mcap_encrypted?(junk)
  end

  def test_records_after_auth_are_refused
    %w[metadata_after_auth attachment_after_auth channel_after_auth auth_duplicated].each do |name|
      out_dir = @tmp.join(name)
      err = assert_raises(SDK::Error) { decrypt("tampered/#{name}.mcap", out_dir) }
      assert_equal SDK::ErrorCode::ERR_MCAP_TAIL_AUTH, err.code, name
      assert_includes err.message, 'follows robocap.auth'
      refute out_dir.join("#{name}.mcap").exist?
    end
  end

  def test_only_the_gcm_scheme_is_supported
    good = { 'robocap_id' => ROBOCAP_ID, 'key_version' => '1', 'cek_wrapped_b64' => 'AAAA' }
    assert_equal 'robocap-mcap-aes128gcm/1', SDK::McapEnc.parse_key_record(good.merge('scheme' => 'robocap-mcap-aes128gcm/1')).scheme
    ['robocap-mcap-aes128ctr/1', 'robocap-mcap-aes128gcm/2', ''].each do |scheme|
      err = assert_raises(SDK::Error) { SDK::McapEnc.parse_key_record(good.merge('scheme' => scheme)) }
      assert_equal SDK::ErrorCode::ERR_MCAP_SCHEME_UNSUPPORTED, err.code, scheme
    end
  end

  def test_load_mcap_key_record
    key = SDK.load_mcap_key_record(MCAP_DIR.join('closed.mcap'))
    assert_equal ROBOCAP_ID, key.robocap_id
    assert_equal 'robocap-mcap-aes128gcm/1', key.scheme
    assert_equal 256, key.cek_wrapped.bytesize
    err = assert_raises(SDK::Error) { SDK.load_mcap_key_record(MCAP_DIR.join('plain.mcap')) }
    assert_equal SDK::ErrorCode::ERR_MCAP_NOT_ENCRYPTED, err.code
  end

  # test-vectors/mcap/intermediate.json is what the SDK computes, step by step.
  def test_intermediate_values_match_the_sdk
    enc = SDK::McapEnc
    intermediate = JSON.parse(MCAP_DIR.join('intermediate.json').read)
    priv = OpenSSL::PKey.read(TEST_VECTORS_DIR.join(intermediate.fetch('private_key')).binread)
    intermediate.fetch('files').each do |name, expected|
      path = MCAP_DIR.join(name)
      cek = SDK::RSAOAEP.unwrap_cek(SDK.load_mcap_key_record(path).cek_wrapped, priv)
      assert_equal expected['cek_hex'], cek.unpack1('H*'), name

      records = []
      path.open('rb') do |f|
        enc.each_record_head(f, path.size) { |h| records << [h, enc.read_content(f, h)] }
      end
      digest = Digest::SHA256.new
      described = []
      chunks = []
      tags = ''.b
      closing = ''.b
      i = 0
      while i < records.size
        head, content = records[i]
        break if head.opcode == enc::OP_DATA_END # the summary repeats Schemas and Channels

        rec = enc.record_bytes(head.opcode, content)
        meta_name = head.opcode == enc::OP_METADATA ? enc.metadata_name(content) : nil
        if [enc::OP_HEADER, enc::OP_SCHEMA, enc::OP_CHANNEL].include?(head.opcode) || meta_name == enc::KEY_RECORD
          digest.update(rec)
          described << { 'offset' => head.offset, 'sha256' => Digest::SHA256.hexdigest(rec) }
        elsif head.opcode == enc::OP_CHUNK
          indexes = []
          while i + 1 < records.size && records[i + 1][0].opcode == enc::OP_MESSAGE_INDEX
            i += 1
            indexes << records[i][1]
          end
          start, stop, uncompressed = content.unpack('Q<Q<Q<')
          _, p = enc.string_at(content, 28)
          env = content.byteslice(p + 8, enc.u64(content, p))
          seq = chunks.size
          aad = enc.chunk_aad(seq, start, stop, uncompressed, indexes.size, digest.digest,
                              indexes.map { |c| enc.record_bytes(enc::OP_MESSAGE_INDEX, c) }.join.b)
          tag = env.byteslice(12 + uncompressed, 16)
          plain = SDK::DecryptMcap.gcm_open(cek, env.byteslice(0, 12), env.byteslice(12, uncompressed + 16), aad)
          assert_equal enc.chunk_nonce(seq), env.byteslice(0, 12)
          chunks << { 'seq' => seq, 'nonce_hex' => env.byteslice(0, 12).unpack1('H*'), 'aad_hex' => aad.unpack1('H*'),
                      'description_digest_hex' => digest.hexdigest, 'tag_hex' => tag.unpack1('H*'),
                      'plaintext_sha256' => Digest::SHA256.hexdigest(plain) }
          tags << tag
        elsif meta_name == enc::AUTH_RECORD
          aad = enc.tail_aad(digest.digest, chunks.size, Digest::SHA256.digest(tags), closing)
          assert_equal expected['tail']['aad_hex'], aad.unpack1('H*'), name
          assert_equal expected['tail']['tags_sha256_hex'], Digest::SHA256.hexdigest(tags)
          SDK::DecryptMcap.gcm_open(cek, enc::AUTH_NONCE, [expected['tail']['tag_hex']].pack('H*'), aad)
        elsif [enc::OP_ATTACHMENT, enc::OP_METADATA].include?(head.opcode)
          closing << rec
        end
        i += 1
      end

      assert_equal(expected['description_records'].map { |d| d.slice('offset', 'sha256') }, described)
      assert_equal expected['description_digest_final_hex'], digest.hexdigest
      assert_equal expected['chunks'].size, chunks.size
      chunks.zip(expected['chunks']).each do |got, want|
        got.each { |field, value| assert_equal want[field], value, "#{name} chunk #{got['seq']} #{field}" }
      end
      assert_nil expected['tail'] if name == 'repaired.mcap'
    end
  end
end
