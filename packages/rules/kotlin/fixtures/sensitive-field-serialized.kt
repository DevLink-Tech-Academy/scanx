// Plan 12 Task 9: entity properties holding a secret without @JsonIgnore.
@Entity
class User {
    var username: String = ""
    var password: String = "" // expect-finding: kt.sensitive-field-serialized covers: JPA @Entity
    @Column(name = "api_key") var apiKey: String = "" // expect-finding: kt.sensitive-field-serialized covers: JPA @Entity
    @JsonIgnore var token: String = ""

    fun login() {
        val pin: String = "1"
    }
}

// Depth: Spring Data MongoDB documents.
@Document(collection = "accounts")
class Account {
    var name: String = ""
    var secret: String = "" // expect-finding: kt.sensitive-field-serialized covers: Spring Data MongoDB
    @JsonIgnore var apiKey: String = ""
}
