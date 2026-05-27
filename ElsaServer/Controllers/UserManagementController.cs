using Elsa.EntityFrameworkCore.Modules.Identity;
using Elsa.Identity.Contracts;
using Elsa.Identity.Entities;
using Elsa.Identity.Models;

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace ElsaServer.Controllers;

// ─── Request / Response models ────────────────────────────────────────────────

public record CreateUserRequest(
    string         Name,
    string         Password,
    List<string>?  Roles);

public record UpdateUserRequest(
    List<string>?  Roles,
    string?        NewPassword);

public record ChangePasswordRequest(
    string OldPassword,
    string NewPassword);

public record UserResponse(
    string        Id,
    string        Name,
    List<string>  Roles);

// ─── Controller ───────────────────────────────────────────────────────────────

/// <summary>
/// Full CRUD for users when AuthType = "StoreBased".
/// All endpoints require an authenticated caller (JWT Bearer or API key).
///
/// Routes:
///   GET    /api/user-management/users
///   GET    /api/user-management/users/{name}
///   POST   /api/user-management/users
///   PUT    /api/user-management/users/{name}
///   DELETE /api/user-management/users/{name}
///   POST   /api/user-management/users/{name}/change-password
/// </summary>
[ApiController]
[Route("api/user-management/users")]
[Authorize]
public class UserManagementController : ControllerBase
{
    private readonly IUserStore      _userStore;
    private readonly ISecretHasher   _secretHasher;
    private readonly IServiceProvider _sp;

    public UserManagementController(
        IUserStore userStore,
        ISecretHasher secretHasher,
        IServiceProvider sp)
    {
        _userStore    = userStore;
        _secretHasher = secretHasher;
        _sp           = sp;
    }

    // Returns the EF Core DB context if StoreBased; null otherwise.
    private IdentityElsaDbContext? Db => _sp.GetService<IdentityElsaDbContext>();

    // ── GET /api/user-management/users ────────────────────────────────────────
    [HttpGet]
    public async Task<IActionResult> List(CancellationToken ct)
    {
        var db = Db;
        if (db is null)
            return StatusCode(501, "User listing is only available in StoreBased auth mode.");

        var users = await db.Users
            .AsNoTracking()
            .Select(u => new UserResponse(u.Id, u.Name, u.Roles.ToList()))
            .ToListAsync(ct);

        return Ok(users);
    }

    // ── GET /api/user-management/users/{name} ────────────────────────────────
    [HttpGet("{name}")]
    public async Task<IActionResult> Get(string name, CancellationToken ct)
    {
        var user = await _userStore.FindAsync(new UserFilter { Name = name }, ct);
        if (user is null) return NotFound();
        return Ok(Map(user));
    }

    // ── POST /api/user-management/users ──────────────────────────────────────
    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CreateUserRequest req, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.Name))
            return BadRequest("Name is required.");
        if (string.IsNullOrWhiteSpace(req.Password))
            return BadRequest("Password is required.");

        // Check for duplicate
        var existing = await _userStore.FindAsync(new UserFilter { Name = req.Name }, ct);
        if (existing is not null)
            return Conflict($"User '{req.Name}' already exists.");

        var hashed = _secretHasher.HashSecret(req.Password);
        var user = new User
        {
            Id                 = Guid.NewGuid().ToString("N"),
            Name               = req.Name,
            HashedPassword     = hashed.EncodeSecret(),
            HashedPasswordSalt = hashed.EncodeSalt(),
            Roles              = req.Roles ?? []
        };

        await _userStore.SaveAsync(user, ct);
        return CreatedAtAction(nameof(Get), new { name = user.Name }, Map(user));
    }

    // ── PUT /api/user-management/users/{name} ────────────────────────────────
    [HttpPut("{name}")]
    public async Task<IActionResult> Update(string name, [FromBody] UpdateUserRequest req, CancellationToken ct)
    {
        var user = await _userStore.FindAsync(new UserFilter { Name = name }, ct);
        if (user is null) return NotFound();

        if (req.Roles is not null)
            user.Roles = req.Roles;

        if (!string.IsNullOrWhiteSpace(req.NewPassword))
        {
            var hashed = _secretHasher.HashSecret(req.NewPassword);
            user.HashedPassword     = hashed.EncodeSecret();
            user.HashedPasswordSalt = hashed.EncodeSalt();
        }

        await _userStore.SaveAsync(user, ct);
        return Ok(Map(user));
    }

    // ── DELETE /api/user-management/users/{name} ─────────────────────────────
    [HttpDelete("{name}")]
    public async Task<IActionResult> Delete(string name, CancellationToken ct)
    {
        var user = await _userStore.FindAsync(new UserFilter { Name = name }, ct);
        if (user is null) return NotFound();

        await _userStore.DeleteAsync(new UserFilter { Name = name }, ct);
        return NoContent();
    }

    // ── POST /api/user-management/users/{name}/change-password ───────────────
    [HttpPost("{name}/change-password")]
    public async Task<IActionResult> ChangePassword(
        string name,
        [FromBody] ChangePasswordRequest req,
        CancellationToken ct)
    {
        var user = await _userStore.FindAsync(new UserFilter { Name = name }, ct);
        if (user is null) return NotFound();

        // Verify old password
        var valid = _secretHasher.VerifySecret(req.OldPassword, user.HashedPassword, user.HashedPasswordSalt);
        if (!valid)
            return BadRequest("Old password is incorrect.");

        var hashed = _secretHasher.HashSecret(req.NewPassword);
        user.HashedPassword     = hashed.EncodeSecret();
        user.HashedPasswordSalt = hashed.EncodeSalt();

        await _userStore.SaveAsync(user, ct);
        return Ok("Password changed successfully.");
    }

    private static UserResponse Map(User u)
        => new(u.Id, u.Name, u.Roles.ToList());
}
