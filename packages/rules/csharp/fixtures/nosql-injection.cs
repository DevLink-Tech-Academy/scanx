namespace Fixtures
{
    public class Mongo
    {
        public BsonDocument Filter()
        {
            string q = Request.QueryString["q"];
            return BsonDocument.Parse(q); // expect-finding: cs.nosql-injection covers: MongoDB.Driver
        }

        // Hardened: the value is a field value.
        public BsonDocument FilterSafe()
        {
            string q = Request.QueryString["q"];
            return new BsonDocument("name", q);
        }

        // Azure Cosmos DB SQL API with a request-built query.
        public void Cosmos(Container container)
        {
            string name = Request.QueryString["name"];
            var def = new QueryDefinition("SELECT * FROM c WHERE c.name = '" + name + "'"); // expect-finding: cs.nosql-injection covers: Azure Cosmos DB
            container.GetItemQueryIterator<User>($"SELECT * FROM c WHERE c.name = '{name}'"); // expect-finding: cs.nosql-injection covers: Azure Cosmos DB
        }

        // Hardened: a constant Cosmos query with a bound parameter.
        public void CosmosSafe(Container container)
        {
            string name = Request.QueryString["name"];
            var def = new QueryDefinition("SELECT * FROM c WHERE c.name = @name").WithParameter("@name", name);
            container.GetItemQueryIterator<User>(def);
            container.GetItemQueryIterator<User>(new QueryDefinition("SELECT * FROM c WHERE c.name = @name").WithParameter("@name", name));
        }

        // RavenDB raw RQL built from request data.
        public void Raven(IDocumentSession session)
        {
            string name = Request.QueryString["name"];
            session.Advanced.RawQuery<User>("from Users where Name = '" + name + "'").ToList(); // expect-finding: cs.nosql-injection covers: RavenDB
        }

        // Hardened: RQL with a named parameter.
        public void RavenSafe(IDocumentSession session)
        {
            string name = Request.QueryString["name"];
            session.Advanced.RawQuery<User>("from Users where Name = $name").AddParameter("name", name).ToList();
        }
    }
}
