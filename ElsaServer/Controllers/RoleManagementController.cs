using Elsa.Identity.Contracts;
using Elsa.Identity.Entities;
using Elsa.Identity.Models;

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace ElsaServer.Controllers;

// ─── Request / Response models ────────────────────────────────────────────────

public record CreateRoleRequest(
    string        Name,
    List<string>? Permissions);

public record UpdateRoleRequest(
    string?       Name,
    List<string>? Permissions);

public record RoleResponse(
    string       Id,
    string       Name,
    List<string> Permissions);

// ─── Controller ───────────────────────────────────────────────────────────────

/// <summary>
/// Full CRUD for roles when AuthType = "StoreBased" (or any store provider).
/// All endpoints require an authenticated caller.
///
/// Routes:
///   GET    /api/user-management/roles
///   GET    /api/user-management/roles/{id}
///   POST   /api/user-management/roles
///   PUT    /api/user-management/roles/{id}
///   DELETE /api/user-management/roles/{id}
///
/// Permissions reference (use in roles):
///   *                            – all permissions (admin)
///   workflows:read               – read workflow definitions
///   workflows:write              – create/update workflow definitions
///   workflows:publish            – publish/retract workflow definitions
///   workflows:delete             – delete workflow definitions
///   workflow-instances:read      – read workflow instances
///   workflow-instances:write     – create/update workflow instances
///   workflow-instances:delete    – delete workflow instances
/// </summary>
[ApiController]
[Route("api/user-management/roles")]
[Authorize]
public class RoleManagementController : ControllerBase
{
    private readonly IRoleStore _roleStore;

    public RoleManagementController(IRoleStore roleStore)
        => _roleStore = roleStore;

    // ── GET /api/user-management/roles ───────────────────────────────────────
    [HttpGet]
    public async Task<IActionResult> List(CancellationToken ct)
    {
        // Empty filter returns all roles
        var roles = await _roleStore.FindManyAsync(new RoleFilter(), ct);
        return Ok(roles.Select(Map));
    }

    // ── GET /api/user-management/roles/{id} ──────────────────────────────────
    [HttpGet("{id}")]
    public async Task<IActionResult> Get(string id, CancellationToken ct)
    {
        var role = await _roleStore.FindAsync(new RoleFilter { Id = id }, ct);
        if (role is null) return NotFound();
        return Ok(Map(role));
    }

    // ── POST /api/user-management/roles ──────────────────────────────────────
    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CreateRoleRequest req, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.Name))
            return BadRequest("Name is required.");

        var role = new Role
        {
            Id          = Guid.NewGuid().ToString("N"),
            Name        = req.Name,
            Permissions = req.Permissions ?? []
        };

        await _roleStore.SaveAsync(role, ct);
        return CreatedAtAction(nameof(Get), new { id = role.Id }, Map(role));
    }

    // ── PUT /api/user-management/roles/{id} ──────────────────────────────────
    [HttpPut("{id}")]
    public async Task<IActionResult> Update(string id, [FromBody] UpdateRoleRequest req, CancellationToken ct)
    {
        var role = await _roleStore.FindAsync(new RoleFilter { Id = id }, ct);
        if (role is null) return NotFound();

        if (!string.IsNullOrWhiteSpace(req.Name))
            role.Name = req.Name;

        if (req.Permissions is not null)
            role.Permissions = req.Permissions;

        await _roleStore.SaveAsync(role, ct);
        return Ok(Map(role));
    }

    // ── DELETE /api/user-management/roles/{id} ───────────────────────────────
    [HttpDelete("{id}")]
    public async Task<IActionResult> Delete(string id, CancellationToken ct)
    {
        var role = await _roleStore.FindAsync(new RoleFilter { Id = id }, ct);
        if (role is null) return NotFound();

        await _roleStore.DeleteAsync(new RoleFilter { Id = id }, ct);
        return NoContent();
    }

    private static RoleResponse Map(Role r)
        => new(r.Id, r.Name, r.Permissions.ToList());
}
