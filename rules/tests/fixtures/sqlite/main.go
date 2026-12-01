// Opens an SQLite database through database/sql and the ncruces driver,
// which runs SQLite compiled to WebAssembly in wazero. Built for the rule
// tests, never run.
package main

import (
	"database/sql"
	"fmt"

	_ "github.com/ncruces/go-sqlite3/driver"
	_ "github.com/ncruces/go-sqlite3/embed"
)

func main() {
	db, err := sql.Open("sqlite3", "file:rules.db")
	if err == nil {
		fmt.Println(db.Ping())
	}
}
