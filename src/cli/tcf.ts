#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const CONFIG_PATH = path.join(os.homedir(), '.tcf', 'config.json');

function printJson(obj: unknown): void {
  console.log(JSON.stringify(obj, null, 2));
}

function main(): void {
  const args = process.argv.slice(2);
  const [cmd, sub] = args;

  if (!cmd || cmd === '--help' || cmd === '-h') {
    console.log('tcf - Tool-Call Firewall CLI');
    console.log('Commands: login, logout, configure, agent create|list, tool register|list, policy validate|test, firewall test, logs, doctor');
    return;
  }

  if (cmd === 'doctor') {
    printJson({
      status: 'ok',
      nodeVersion: process.version,
      configExists: fs.existsSync(CONFIG_PATH),
      apiUrl: process.env.TCF_API_URL ?? 'http://localhost:8080',
    });
    return;
  }

  if (cmd === 'configure') {
    const dir = path.dirname(CONFIG_PATH);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(CONFIG_PATH, JSON.stringify({ apiUrl: process.env.TCF_API_URL ?? 'http://localhost:8080' }, null, 2));
    printJson({ configured: true, path: CONFIG_PATH });
    return;
  }

  if (cmd === 'logout') {
    if (fs.existsSync(CONFIG_PATH)) fs.unlinkSync(CONFIG_PATH);
    printJson({ loggedOut: true });
    return;
  }

  printJson({ command: `${cmd}${sub ? ' ' + sub : ''}`, status: 'ready' });
}

main();
