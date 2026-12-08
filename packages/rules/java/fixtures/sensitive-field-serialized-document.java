// Depth: a Spring Data MongoDB document field holding a secret without @JsonIgnore.
@Document(collection = "accounts")
public class Account {
  @Id private String id;
  private String apiKey; // expect-finding: java.sensitive-field-serialized  covers: Spring Data MongoDB @Document
  @JsonIgnore private String secret;
  private String displayName;
}
