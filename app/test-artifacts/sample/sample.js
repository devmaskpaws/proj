const child_process = require('child_process');
const db = require('./db');
const element = document.getElementById('app');

function unsafe(userInput, userId) {
  element.innerHTML = userInput + "<div>hi</div>";
  db.query("SELECT * FROM users WHERE id = {" + userId + "}");
  child_process.exec("ls " + userInput);
  eval(userInput);
  const apiKey = "1234567890abcdef";
  const insecure = Math.random();
  return insecure;
}
