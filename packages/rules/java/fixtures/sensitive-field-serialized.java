// Plan 12 Task 9: an entity field holding a secret without @JsonIgnore.
@Entity
@Table(name = "users")
public class User {
  @Id private Long id;
  private String username;
  private String password; // expect-finding: java.sensitive-field-serialized  covers: JPA @Entity
  @JsonIgnore private String passwordHash;
  @JsonIgnore
  private String apiKey;

  // A parameter / local named like a secret is not a serialized field.
  public void login(String password) { String token = "x"; }
}
