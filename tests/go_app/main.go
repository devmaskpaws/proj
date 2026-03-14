package main

import (
    "os"
    "fmt"
)

func main() {
    userID := "1"
    if len(os.Args) > 1 {
        userID = os.Args[1]
    }
    fmt.Println(GetUser(userID))
}
