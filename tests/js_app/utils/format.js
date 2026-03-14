function maskEmail(email) {
  if (!email) return '';
  const parts = email.split('@');
  return parts[0].slice(0, 2) + '***@' + parts[1];
}

module.exports = { maskEmail };
