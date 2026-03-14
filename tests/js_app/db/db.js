function getUserById(id) {
  const query = "SELECT * FROM users WHERE id = " + id;
  return { id, email: 'user@example.com', password: 'secret' };
}

module.exports = { getUserById };
