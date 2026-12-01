// Opens PostgreSQL, Redis and MongoDB clients. Built for the rule tests,
// never run.
package main

import (
	"context"
	"database/sql"
	"fmt"

	_ "github.com/lib/pq"
	"github.com/redis/go-redis/v9"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func main() {
	db, err := sql.Open("postgres", "postgres://127.0.0.1/rules")
	if err == nil {
		fmt.Println(db.Ping())
	}
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6379"})
	fmt.Println(rdb.Ping(context.Background()).Err())
	client, err := mongo.Connect(options.Client().ApplyURI("mongodb://127.0.0.1"))
	if err == nil {
		fmt.Println(client.Ping(context.Background(), nil))
	}
}
