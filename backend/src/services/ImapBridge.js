/**
 * FishGuard AI - Direct IMAP Bridge Runner for Node.js
 * Calls ml-engine/imap_bridge.py directly using python3
 */

const { execFile } = require('child_process');
const path = require('path');

const SCRIPT_PATH = path.resolve(__dirname, '../../../ml-engine/imap_bridge.py');
const VENV_PYTHON = path.resolve(__dirname, '../../../ml-engine/venv/bin/python3');

function getPythonCmd() {
  const fs = require('fs');
  if (fs.existsSync(VENV_PYTHON)) {
    return VENV_PYTHON;
  }
  return 'python3';
}

function runImapBridge(action, payload) {
  return new Promise((resolve, reject) => {
    const pythonCmd = getPythonCmd();
    const payloadStr = JSON.stringify(payload);

    execFile(pythonCmd, [SCRIPT_PATH, action, payloadStr], { timeout: 90000, maxBuffer: 20 * 1024 * 1024 }, (error, stdout, stderr) => {
      // First check if stdout has valid JSON even if a warning or timeout occurred
      const trimmed = (stdout || '').trim();
      const jsonMatch = trimmed.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        try {
          const parsed = JSON.parse(jsonMatch[0]);
          return resolve(parsed);
        } catch (e) {
          // continue to error handling
        }
      }

      if (error) {
        if (error.killed || error.signal === 'SIGTERM') {
          return reject(new Error('IMAP connection timed out while downloading emails. Try fetching fewer emails.'));
        }
        return reject(new Error(stderr || error.message || 'IMAP execution failed'));
      }
      reject(new Error(stderr || stdout || 'No response from IMAP process'));
    });
  });
}

module.exports = {
  runImapBridge
};
