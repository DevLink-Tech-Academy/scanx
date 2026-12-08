// scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate, *.session-fixation, *.user-enumeration (adjudicates only entity-exposure)
public class UsersController : ControllerBase
{
    [HttpGet("users")]
    public async Task<IActionResult> List() { return Ok(await _db.Users.ToListAsync()); } // expect-finding: cs.entity-exposure covers: EF Core DbSet

    // Hardened: projected to a DTO.
    [HttpGet("users/summary")]
    public async Task<IActionResult> Summary() { return Ok(await _db.Users.Select(u => new UserDto(u.Id, u.Name)).ToListAsync()); }

    [HttpGet("users/{id}")]
    public async Task<IActionResult> Get(int id) { return Ok(_mapper.Map<UserDto>(await _db.Users.FindAsync(id))); }

    // Plan 13: a repository / service result returned as-is.
    [HttpGet("accounts/{id}")]
    public async Task<IActionResult> Account(int id)
    {
        var account = await _accountRepository.GetByIdAsync(id);
        return Ok(account); // expect-finding: cs.entity-exposure covers: repository pattern
    }

    [HttpGet("orders")]
    public IActionResult Orders()
    {
        var orders = _orderService.ListOrders();
        return Json(orders); // expect-finding: cs.entity-exposure covers: repository pattern
    }

    // Plan 13: AutoMapper mapping onto a persistence type (not a DTO / view model).
    [HttpGet("profiles/{id}")]
    public IActionResult Profile(int id) { return Ok(_mapper.Map<UserProfile>(_profileRepository.Get(id))); } // expect-finding: cs.entity-exposure covers: AutoMapper

    // Hardened: the repository result is mapped to a view model / DTO first.
    [HttpGet("accounts/{id}/summary")]
    public async Task<IActionResult> AccountSummary(int id)
    {
        var account = await _accountRepository.GetByIdAsync(id);
        var view = _mapper.Map<AccountView>(account);
        return Ok(view);
    }

    [HttpGet("settings")]
    public IActionResult Settings() { var cfg = _options.Value; return Ok(cfg); }

    // Plan 13 review: not a repository lookup (constraints apply to function-contains).
    [HttpGet("parse")]
    public IActionResult ParseIt(string s) { var n = int.Parse(s); return Ok(n); }

    [HttpPost("cmd")]
    public async Task<IActionResult> Send(CreateCmd cmd) { var r = await _mediator.Send(cmd); return Ok(r); }

    [HttpGet("count")]
    public async Task<IActionResult> Count() { var c = await _orderRepository.CountAsync(); return Ok(c); }

    // Plan 13 review: DTO arrays, view models (Vm) and nested generics are DTOs.
    [HttpGet("dtos")]
    public IActionResult Dtos() { return Ok(_mapper.Map<UserDto[]>(_userRepository.GetAll())); }

    [HttpGet("vms")]
    public IActionResult Vms() { return Ok(_mapper.Map<List<UserVm>>(_userRepository.GetAll())); }

    [HttpGet("nested")]
    public IActionResult Nested() { return Ok(_mapper.Map<Dictionary<int, List<UserDto>>>(_userRepository.GetAll())); }
}

// Plan 13 review: a repository returning its own query is not an API response.
public class UserRepository
{
    public List<User> All() { return _db.Users.ToList(); }
    public async Task<List<User>> AllAsync() { return await _db.Users.ToListAsync(); }
}
