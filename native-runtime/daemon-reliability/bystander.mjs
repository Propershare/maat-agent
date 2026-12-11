#!/usr/bin/env node
// A long-lived, uninvolved process used to prove recovery never blanket-kills.
setInterval(() => {}, 1 << 30);
process.stdout.write(`${JSON.stringify({ ready: true, pid: process.pid })}\n`);
