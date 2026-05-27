using Elsa.EntityFrameworkCore.Modules.Identity;
using Elsa.Identity.Contracts;
using Elsa.Identity.Entities;
using Elsa.Identity.Models;

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace ElsaServer.Controllers;

// ─── Request / Response models ────────────────────────────────────────────────

public record CreateApplicationRequest(
    string        Name,
    List<string>? Roles);

public record ApplicationResponse(
    string       Id,
    string       ClientId,
    string       Name,
    List<string> Roles);

/// <summary>
/// Returned only on creation / key rotation — the raw API key is shown ONCE and never stored.
/// </summary>
public record ApplicationCreatedResponse(
    string       Id,
    string       ClientId,
    string       Name,
    List<string> Roles,
    string       ApiKey);   // IMPORTANT: shown once, store it securely

// ─── Controller ───────────────────────────────────────────────────────────────

/// <summary>
/// Manage API-key applications when AuthType = "StoreBased".
/// An application is a non-human caller that authenticates with an API key.
///
/// The raw API key is returned ONLY on creation or rotation.
/// It is never stored in plaintext; only its hash is kept in the database.
///
/// Header format when using the key: Authorization: ApiKey {key}
///
/// Routes:
///   GET    /api/user-management/applications
///   GET    /api/user-management/applications/{id}
///   POST   /api/user-management/applications              → returns ApiKey (ONCE)
///   DELETE /api/user-management/applications/{id}
///   POST   /api/user-management/applications/{id}/rotate-key → returns new ApiKey (ONCE)
/// </summary>
[ApiController]
[Route("api/user-management/applications")]
[Authorize]
public class ApplicationManagementController : ControllerBase
{
    private readonly IApplicationStore  _appStore;
    private readonly ISecretHasher      _secretHasher;
    private readonly IApiKeyGenerator   _apiKeyGen;
    private readonly IClientIdGenerator _clientIdGen;
    private readonly IServiceProvider   _sp;

    public ApplicationManagementController(
        IApplicationStore  appStore,
        ISecretHasher      secretHasher,
        IApiKeyGenerator   apiKeyGen,
        IClientIdGenerator clientIdGen,
        IServiceProvider   sp)
    {
        _appStore    = appStore;
        _secretHasher = secretHasher;
        _apiKeyGen   = apiKeyGen;
        _clientIdGen = clientIdGen;
        _sp          = sp;
    }

    private IdentityElsaDbContext? Db => _sp.GetService<IdentityElsaDbContext>();

    // ── GET /api/user-management/applications ────────────────────────────────
    [HttpGet]
    public async Task<IActionResult> List(CancellationToken ct)
    {
        var db = Db;
        if (db is null)
            return StatusCode(501, "Application listing is only available in StoreBased auth mode.");

        var apps = await db.Applications
            .AsNoTracking()
            .Select(a => new ApplicationResponse(a.Id, a.ClientId, a.Name, a.Roles.ToList()))
            .ToListAsync(ct);

        return Ok(apps);
    }

    // ── GET /api/user-management/applications/{id} ───────────────────────────
    [HttpGet("{id}")]
    public async Task<IActionResult> Get(string id, CancellationToken ct)
    {
        var app = await _appStore.FindAsync(new ApplicationFilter { Id = id }, ct);
        if (app is null) return NotFound();
        return Ok(MapSafe(app));
    }

    // ── POST /api/user-management/applications ───────────────────────────────
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateApplicationRequest req,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.Name))
            return BadRequest("Name is required.");

        var clientId = await _clientIdGen.GenerateAsync(ct);
        var rawKey   = _apiKeyGen.Generate(clientId);
        var hashed   = _secretHasher.HashSecret(rawKey);

        var app = new Application
        {
            Id                      = Guid.NewGuid().ToString("N"),
            ClientId                = clientId,
            Name                    = req.Name,
            HashedApiKey            = hashed.EncodeSecret(),
            HashedApiKeySalt        = hashed.EncodeSalt(),
            HashedClientSecret      = string.Empty,
            HashedClientSecretSalt  = string.Empty,
            Roles                   = req.Roles ?? []
        };

        await _appStore.SaveAsync(app, ct);

        // Return the raw key ONCE – it cannot be recovered afterwards
        return CreatedAtAction(
            nameof(Get), new { id = app.Id },
            new ApplicationCreatedResponse(app.Id, app.ClientId, app.Name, app.Roles.ToList(), rawKey));
    }

    // ── DELETE /api/user-management/applications/{id} ────────────────────────
    [HttpDelete("{id}")]
    public async Task<IActionResult> Delete(string id, CancellationToken ct)
    {
        var app = await _appStore.FindAsync(new ApplicationFilter { Id = id }, ct);
        if (app is null) return NotFound();

        await _appStore.DeleteAsync(new ApplicationFilter { Id = id }, ct);
        return NoContent();
    }

    // ── POST /api/user-management/applications/{id}/rotate-key ───────────────
    [HttpPost("{id}/rotate-key")]
    public async Task<IActionResult> RotateKey(string id, CancellationToken ct)
    {
        var app = await _appStore.FindAsync(new ApplicationFilter { Id = id }, ct);
        if (app is null) return NotFound();

        var rawKey = _apiKeyGen.Generate(app.ClientId);
        var hashed = _secretHasher.HashSecret(rawKey);

        app.HashedApiKey     = hashed.EncodeSecret();
        app.HashedApiKeySalt = hashed.EncodeSalt();

        await _appStore.SaveAsync(app, ct);

        // Return the new raw key ONCE
        return Ok(new ApplicationCreatedResponse(
            app.Id, app.ClientId, app.Name, app.Roles.ToList(), rawKey));
    }

    private static ApplicationResponse MapSafe(Application a)
        => new(a.Id, a.ClientId, a.Name, a.Roles.ToList());
}
