package fixtures

import (
	"net/http"

	"go.mongodb.org/mongo-driver/bson"
)

func filter(r *http.Request) bson.M {
	var f bson.M
	bson.UnmarshalExtJSON([]byte(r.FormValue("q")), true, &f) // expect-finding: go.nosql-injection  covers: mongo-go-driver
	return f
}

func where(r *http.Request) bson.M {
	return bson.M{"$where": r.FormValue("js")} // expect-finding: go.nosql-injection
}

func whereMixed(r *http.Request) bson.M {
	return bson.M{"$where": r.FormValue("js"), "active": true} // expect-finding: go.nosql-injection
}

func whereDoc(r *http.Request) bson.D {
	return bson.D{{"$where", r.FormValue("js")}} // expect-finding: go.nosql-injection
}

// Hardened: a field value, not an operator.
func filterSafe(r *http.Request) bson.M {
	return bson.M{"name": r.FormValue("q")}
}

// Depth parity: go-redis Lua scripts and raw commands.
func redisEval(r *http.Request, rdb *redis.Client) {
	rdb.Eval(r.Context(), "return redis.call('GET', '"+r.FormValue("k")+"')", nil) // expect-finding: go.nosql-injection  covers: go-redis
}

func redisScript(r *http.Request) {
	redis.NewScript(r.FormValue("lua")) // expect-finding: go.nosql-injection
}

func redisDo(ctx context.Context, r *http.Request, rdb *redis.Client) {
	rdb.Do(ctx, r.FormValue("cmd"), "key") // expect-finding: go.nosql-injection
}

// Hardened: constant script and command; user data only as KEYS / ARGV / key values.
// An HTTP client's Do is not a Redis command.
func redisSafe(ctx context.Context, r *http.Request, rdb *redis.Client, client *http.Client, req *http.Request) {
	rdb.Eval(ctx, "return redis.call('GET', KEYS[1])", []string{r.FormValue("k")})
	rdb.Do(ctx, "GET", r.FormValue("k"))
	rdb.Get(ctx, r.FormValue("k"))
	client.Do(req)
}

// Hardened: a generic API client / connection pool Do(ctx, request) is not go-redis.
func apiClientDo(r *http.Request, client *api.Client, conn *grpc.ClientConn, pool *workers.Pool) {
	client.Do(r.Context(), r.FormValue("op"))
	conn.Do(r.Context(), r.FormValue("op"))
	pool.Eval(r.Context(), r.FormValue("job"))
}
