// Run this once to install dependencies
const { exec } = require('child_process');
const fs = require('fs');

console.log('📦 Installing dependencies for Trading Platform...');

exec('npm install', (error, stdout, stderr) => {
  if (error) {
    console.error(`❌ Installation error: ${error}`);
    return;
  }
  console.log(stdout);
  console.log(stderr);
  console.log('✅ Dependencies installed successfully!');
  console.log('');
  console.log('🚀 To start the server:');
  console.log('   cd backend');
  console.log('   node server.js');
  console.log('');
  console.log('🌐 Open in browser: http://localhost:5000');
});