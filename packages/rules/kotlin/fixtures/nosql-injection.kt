import org.bson.Document
import javax.servlet.http.HttpServletRequest

class NoSql {
    fun find(request: HttpServletRequest): Document {
        val filter = request.getParameter("q")
        return Document.parse(filter) // expect-finding: kt.nosql-injection covers: MongoDB Java driver
    }

    // Hardened: the value is a field value, not a query document.
    fun findSafe(request: HttpServletRequest): Document {
        return Document("name", request.getParameter("q"))
    }

    // Depth: Spring Data MongoDB raw query document.
    fun spring(request: HttpServletRequest, mongo: MongoTemplate): List<Document> {
        val filter = request.getParameter("q")
        return mongo.find(BasicQuery(filter), Document::class.java) // expect-finding: kt.nosql-injection covers: Spring Data MongoDB
    }

    // An operator-bearing raw query document is still a sink (the KMongo typed-filter
    // exclusion applies to find/findOne filters only).
    fun springEq(request: HttpServletRequest, mongo: MongoTemplate): List<Document> {
        val age = request.getParameter("age")
        return mongo.find(BasicQuery("{ \"age\": { \"\$eq\": " + age + " } }"), Document::class.java) // expect-finding: kt.nosql-injection
    }

    // Hardened: a typed criteria value.
    fun springSafe(request: HttpServletRequest, mongo: MongoTemplate): List<Document> {
        return mongo.find(Query(Criteria.where("name").`is`(request.getParameter("q"))), Document::class.java)
    }
}

// Depth phase 1: KMongo JSON-string filters.
class KtKMongo {
    fun find(request: HttpServletRequest, collection: MongoCollection<User>): List<User> {
        val name = request.getParameter("name")
        return collection.find("{ name: '$name' }").toList() // expect-finding: kt.nosql-injection covers: KMongo
    }

    fun toBson(request: HttpServletRequest, collection: MongoCollection<User>): List<User> {
        val filter = request.getParameter("q")
        return collection.find(KMongoUtil.toBson(filter)).toList() // expect-finding: kt.nosql-injection covers: KMongo
    }

    // Hardened: a typed filter; the request value is a field value only.
    fun findSafe(request: HttpServletRequest, collection: MongoCollection<User>): List<User> {
        val name = request.getParameter("name")
        return collection.find(User::name eq name).toList()
    }

    // Hardened: a constant JSON filter.
    fun findConst(collection: MongoCollection<User>): List<User> {
        return collection.find("{ active: true }").toList()
    }
}
