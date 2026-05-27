using Elsa.EntityFrameworkCore.Modules.Identity;
using Elsa.Identity.Contracts;
using Elsa.Identity.Entities;
using Elsa.Identity.Models;

using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace ElsaServer.Services;

/// <summary>
/// Runs once on startup (StoreBased mode only).
/// If no users exist in the database, seeds the initial admin role and admin user
/// from the Elsa:StoreSeed section in appsettings.json.
///
/// Sample config:
/// "Elsa": {
///   "AuthType": "StoreBased",
///   "StoreSeed": {
///     "AdminRole": { "Name": "admin", "Permissions": [ "*" ] },
///     "ReadonlyRole": { "Name": "readonly", "Permissions": [ "workflows:read", "workflow-instances:read" ] },
///     "AdminUser": { "Name": "admin", "Password": "Admin1234!", "Roles": [ "admin" ] }
///   }
/// }
/// </summary>
public sealed class StoreBasedSeeder : IHostedService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IConfiguration        _config;
    private readonly ILogger<StoreBasedSeeder> _log;

    public StoreBasedSeeder(
        IServiceScopeFactory scopeFactory,
        IConfiguration config,
        ILogger<StoreBasedSeeder> log)
    {
        _scopeFactory = scopeFactory;
        _config       = config;
        _log          = log;
    }

    public async Task StartAsync(CancellationToken ct)
    {
        var authType = _config["Elsa:AuthType"] ?? "Admin";
        if (!authType.Equals("StoreBased", StringComparison.OrdinalIgnoreCase))
            return;

        await using var scope = _scopeFactory.CreateAsyncScope();
        var db     = scope.ServiceProvider.GetRequiredService<IdentityElsaDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<ISecretHasher>();

        // Skip if any user already exists
        if (await db.Users.AnyAsync(ct))
        {
            _log.LogInformation("StoreBasedSeeder: users already present – skipping seed.");
            return;
        }

        var seedSection = _config.GetSection("Elsa:StoreSeed");

        // ── 1. Seed roles ────────────────────────────────────────────────────────
        var adminRoleName    = seedSection["AdminRole:Name"]    ?? "admin";
        var readonlyRoleName = seedSection["ReadonlyRole:Name"] ?? "readonly";

        var adminPermissions = seedSection.GetSection("AdminRole:Permissions")
                                          .Get<List<string>>() ?? ["*"];
        var readonlyPermissions = seedSection.GetSection("ReadonlyRole:Permissions")
                                             .Get<List<string>>()
                               ?? ["workflows:read", "workflow-instances:read"];

        var adminRole = new Role
        {
            Id          = Guid.NewGuid().ToString("N"),
            Name        = adminRoleName,
            Permissions = adminPermissions
        };
        var readonlyRole = new Role
        {
            Id          = Guid.NewGuid().ToString("N"),
            Name        = readonlyRoleName,
            Permissions = readonlyPermissions
        };

        db.Roles.AddRange(adminRole, readonlyRole);

        // ── 2. Seed admin user ────────────────────────────────────────────────────
        var adminUserName  = seedSection["AdminUser:Name"]     ?? "admin";
        var adminPassword  = seedSection["AdminUser:Password"] ?? "Admin1234!";
        var adminUserRoles = seedSection.GetSection("AdminUser:Roles")
                                        .Get<List<string>>() ?? [adminRoleName];

        var hashed = hasher.HashSecret(adminPassword);

        var adminUser = new User
        {
            Id                   = Guid.NewGuid().ToString("N"),
            Name                 = adminUserName,
            HashedPassword       = hashed.EncodeSecret(),
            HashedPasswordSalt   = hashed.EncodeSalt(),
            Roles                = adminUserRoles
        };

        db.Users.Add(adminUser);
        await db.SaveChangesAsync(ct);

        _log.LogInformation(
            "StoreBasedSeeder: seeded role '{AdminRole}', role '{ReadonlyRole}', user '{User}'.",
            adminRoleName, readonlyRoleName, adminUserName);
    }

    public Task StopAsync(CancellationToken ct) => Task.CompletedTask;
}
