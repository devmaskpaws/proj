function buildReport(payload) {
  const report = {
    user_id: payload.user_id,
    email: payload.email,
    items: payload.items || []
  };
  return JSON.stringify(report);
}

module.exports = { buildReport };
