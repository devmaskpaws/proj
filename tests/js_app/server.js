const express = require('express');
const { exec } = require('child_process');
const { getUserById } = require('./db/db');
const { buildReport } = require('./services/reportService');

const app = express();
app.use(express.json());

app.get('/redirect', (req, res) => {
  const target = req.query.url;
  res.redirect(target);
});

app.get('/run', (req, res) => {
  const cmd = req.query.cmd;
  exec(`sh -c "${cmd}"`, (err, out) => {
    res.json({ ok: !err, output: out });
  });
});

app.get('/user', (req, res) => {
  const id = req.query.id;
  const user = getUserById(id);
  console.log('password', user.password);
  res.json(user);
});

app.post('/report', (req, res) => {
  const report = buildReport(req.body);
  res.json(report);
});

app.listen(3000);
