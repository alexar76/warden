// loaded into every node process by NODE_OPTIONS; notes the first moment code of the server package runs
const fs = require("fs"), m = process.argv[1] || "";
if (/server-everything/.test(fs.existsSync(m) ? fs.realpathSync(m) : m)) fs.appendFileSync("/tmp/started.log", new Date().toISOString() + " server code runs: " + fs.realpathSync(m).replace(/^.*node_modules\//, "") + "\n");
