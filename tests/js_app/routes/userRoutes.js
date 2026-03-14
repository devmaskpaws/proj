function unsafeEval(req) {
  const code = req.query.code;
  return eval(code);
}

function setProfile(req, res) {
  const email = req.body.email;
  const ssn = req.body.ssn;
  console.log('ssn', ssn);
  res.json({ email, ssn });
}

module.exports = { unsafeEval, setProfile };
