module.exports = {
  apps: [
    {
      name: 'sentinalx-platform',
      script: 'server/index.js',
      instances: 1,
      exec_mode: 'fork',
      env: {
        NODE_ENV: 'production',
        PORT: 3000,
      },
      max_memory_restart: '512M',
      merge_logs: true,
      time: true,
    },
  ],
};
