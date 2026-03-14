package main

func QueryUser(userID string) string {
    query := "SELECT * FROM users WHERE id = " + userID
    return query
}
