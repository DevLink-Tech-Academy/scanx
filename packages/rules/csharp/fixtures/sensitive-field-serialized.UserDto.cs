// Plan 12 Task 9: a response DTO property holding a secret without [JsonIgnore].
public class UserDto
{
    public int Id { get; set; }
    public string Username { get; set; }
    public string PasswordHash { get; set; } // expect-finding: cs.sensitive-field-serialized covers: model auto-properties
    [JsonIgnore] public string ApiKey { get; set; }
}
