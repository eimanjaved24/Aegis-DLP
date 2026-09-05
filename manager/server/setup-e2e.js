require('dotenv').config({ path: '.env' });
const { createClient } = require('@supabase/supabase-js');
const crypto = require('crypto');
const fs = require('node:fs');

const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);
const PRIVATE_KEY_PEM = process.env.AGENT_UPDATE_SIGNING_PRIVATE_KEY;

if (!PRIVATE_KEY_PEM) {
  console.error('AGENT_UPDATE_SIGNING_PRIVATE_KEY is not set in .env');
  process.exit(1);
}

(async () => {
  // 1. Insert enrollment code
  const { data: codeRow, error: codeErr } = await supabase
    .from('enrollment_codes')
    .insert({ code: 'E7Q9JEG5' })
    .select('code, expires_at')
    .single();

  if (codeErr && codeErr.code !== '23505') {
    console.error('Enrollment code insert failed:', codeErr.message);
    process.exit(1);
  }
  console.log('Enrollment code:', codeRow?.code || 'E7Q9JEG5 (already existed)', codeRow?.expires_at || '');

  // 2. Read build file
  const buildPath = 'test-build-2.0.0.bin';
  const buffer = fs.readFileSync(buildPath);
  const sha256Hash = crypto.createHash('sha256').update(buffer).digest('hex');

  // 3. Sign the hash
  const privateKey = crypto.createPrivateKey(PRIVATE_KEY_PEM);
  const signature = crypto.sign(null, Buffer.from(sha256Hash, 'hex'), privateKey).toString('base64');

  // 4. Upload to storage
  const storagePath = '2.0.0/test-build-2.0.0.bin';
  const { error: uploadErr } = await supabase.storage
    .from('agent-builds')
    .upload(storagePath, buffer, {
      contentType: 'application/octet-stream',
      upsert: true,
    });

  if (uploadErr) {
    console.error('Storage upload failed:', uploadErr.message);
    process.exit(1);
  }
  console.log('Build uploaded to storage:', storagePath);

  // 5. Insert agent_builds record
  const { data: build, error: buildErr } = await supabase
    .from('agent_builds')
    .insert({
      version: '2.0.0',
      storage_bucket: 'agent-builds',
      storage_path: storagePath,
      sha256_hash: sha256Hash,
      signature,
      target_type: 'all',
      target_id: null,
      release_notes: 'E2E test build v2.0.0',
    })
    .select()
    .single();

  if (buildErr) {
    console.error('Build insert failed:', buildErr.message);
    process.exit(1);
  }
  console.log('Build record created:', build.id, build.version);
  console.log('SHA256:', sha256Hash);
  console.log('Signature:', signature);
})();
