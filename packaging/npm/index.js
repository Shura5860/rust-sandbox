"use strict";

const { execFile } = require("node:child_process");

/**
 * Execute an untrusted command inside `rsb ai-exec` and parse its structured JSON report.
 *
 * @param {string} program
 * @param {string[]} [args]
 * @param {object} [opts]
 * @returns {Promise<object>}
 */
function aiExec(program, args = [], opts = {}) {
  const bin = opts.rsbBin || process.env.RSB_BIN || "rsb";
  const cliArgs = ["ai-exec"];

  if (opts.preset) cliArgs.push("--preset", String(opts.preset));
  if (opts.profile) cliArgs.push("--profile", String(opts.profile));
  if (opts.timeoutMs != null) cliArgs.push("--timeout-ms", String(opts.timeoutMs));
  if (opts.memMb != null) cliArgs.push("--mem-mb", String(opts.memMb));
  if (opts.pids != null) cliArgs.push("--pids", String(opts.pids));
  if (opts.noNs) cliArgs.push("--no-ns");
  for (const p of opts.ro || []) cliArgs.push("--ro", String(p));
  for (const p of opts.rw || []) cliArgs.push("--rw", String(p));
  for (const p of opts.cow || []) cliArgs.push("--cow", String(p));
  for (const d of opts.allowDomains || []) cliArgs.push("--allow-domain", String(d));
  for (const pf of opts.portForwards || []) cliArgs.push("--port-forward", String(pf));

  cliArgs.push("--", program, ...args.map(String));

  return new Promise((resolve, reject) => {
    execFile(bin, cliArgs, { maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      const trimmed = (stdout || "").trim();
      if (trimmed.startsWith("{")) {
        try {
          resolve(JSON.parse(trimmed));
          return;
        } catch (parseErr) {
          reject(new Error(`invalid JSON from rsb ai-exec: ${parseErr.message}`));
          return;
        }
      }
      if (err) {
        reject(new Error(`rsb ai-exec failed (${err.code}): ${stderr || err.message}`));
        return;
      }
      reject(new Error(`unexpected output from rsb ai-exec: ${trimmed}`));
    });
  });
}

module.exports = { aiExec };
