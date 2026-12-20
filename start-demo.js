if (process.env.NODE_ENV === 'production') {
  throw new Error('The local demo launcher cannot run with NODE_ENV=production.');
}

process.env.HOST = '127.0.0.1';
process.env.FAIDROP_DEMO_ACCOUNTS = 'true';
if (!process.env.FAIDROP_DEMO_PASSWORD) {
  process.env.FAIDROP_DEMO_PASSWORD = 'FaidropDemo123!';
}

require('./server');
