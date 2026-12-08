// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only connection-string injection)
declare const app: any, mongoose: any;

app.post("/connect", (req: any, res: any) => {
  mongoose.connect("mongodb://" + req.body.host + "/app"); // expect-finding: js.connection-string-injection covers: mongoose
  mongoose.connect(process.env.MONGO_URL);
  mysql.createConnection("mysql://" + req.body.host + "/app"); // expect-finding: js.connection-string-injection covers: mysql
  new Pool({ connectionString: req.body.dsn }); // expect-finding: js.connection-string-injection covers: pg
  new Sequelize(req.body.dsn); // expect-finding: js.connection-string-injection covers: Sequelize
  MongoClient.connect(req.body.url); // expect-finding: js.connection-string-injection covers: MongoDB driver
  new Pool({ connectionString: process.env.DATABASE_URL });
  res.send("ok");
});

// Depth parity: mysql2 pools and knex connections built from request data.
declare const mysql2: any, knex: any;
app.post("/pool", (req: any, res: any) => {
  mysql.createPool("mysql://app@" + req.body.host + "/app"); // expect-finding: js.connection-string-injection covers: mysql2 / knex
  mysql2.createPool({ host: req.body.host, user: "app" }); // expect-finding: js.connection-string-injection covers: mysql2 / knex
  knex({ client: "pg", connection: req.body.dsn }); // expect-finding: js.connection-string-injection covers: mysql2 / knex
  mysql.createPool(process.env.MYSQL_URL);
  knex({ client: "pg", connection: process.env.DATABASE_URL, pool: { max: Number(req.body.max) } });
  res.send("ok");
});
