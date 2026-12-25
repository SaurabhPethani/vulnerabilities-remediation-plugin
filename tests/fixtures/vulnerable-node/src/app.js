const { exec } = require("child_process");
const _ = require("lodash");

function render(name) {
  return "<h1>" + _.escape(name) + "</h1>";
}

function run(cmd) {
  exec(cmd, (err, stdout) => console.log(stdout));
}

function evaluate(expr) {
  return eval(expr);
}

module.exports = { render, run, evaluate };
