using Elsa.Alterations.Extensions;
using Elsa.EntityFrameworkCore.Extensions;
using Elsa.EntityFrameworkCore.Modules.Identity;   // IdentityFeatureExtensions + IdentityElsaDbContext
using Elsa.EntityFrameworkCore.Modules.Management;
using Elsa.EntityFrameworkCore.Modules.Runtime;
using Elsa.Extensions;
using Elsa.Sql.Extensions;                          // UseSql(...) DSL

using ElsaServer.Services;

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

using System;
using System.Threading.Tasks;

namespace ElsaServer
{
    public class Program
    {
        public static void Main(string[] args)
        {
            var builder = WebApplication.CreateBuilder(args);
            var services  = builder.Services;
            var config    = builder.Configuration;

            // ── Read settings ──────────────────────────────────────────────
            var connStr     = config.GetConnectionString("ElsaSqlServer")
                              ?? throw new InvalidOperationException("Connection string 'ElsaSqlServer' not found.");
            var elsaSection = config.GetSection("Elsa");
            var authType    = elsaSection["AuthType"] ?? "Admin";   // Admin | ConfigurationBased | StoreBased | ApiKeyOnly
            var signingKey  = elsaSection["JwtSigningKey"]
                              ?? throw new InvalidOperationException("Elsa:JwtSigningKey not configured.");
            var adminApiKey = elsaSection["AdminApiKey"] ?? "elsa-admin-api-key";

            // ── SQL-activities provider ────────────────────────────────────
            // Elsa:SqlActivities:Provider switches the Elsa.Sql client registered
            // for the SqlQuery / SqlCommand / SqlSingleValue activities.
            // Supported values: SqlServer | PostgreSql | MySql | Sqlite.
            // (Oracle is intentionally not listed – no Elsa.Sql.Oracle package
            // exists at 3.5.3.  To support Oracle, implement a custom
            // ISqlClient derived from BaseSqlClient using Oracle.ManagedDataAccess.)
            var sqlActivitiesProvider = config["Elsa:SqlActivities:Provider"] ?? "SqlServer";

            // ── Controllers (custom REST endpoints) ────────────────────────
            services.AddControllers();

            // ── Swagger / OpenAPI ──────────────────────────────────────────
            services.AddEndpointsApiExplorer();
            services.AddSwaggerGen(c =>
            {
                c.SwaggerDoc("v1", new() { Title = "Elsa Workflow API", Version = "v1" });
                c.CustomSchemaIds(type => type.FullName?.Replace("+", "."));
                // Show auth header in Swagger UI
                c.AddSecurityDefinition("Bearer", new()
                {
                    Type = Microsoft.OpenApi.Models.SecuritySchemeType.Http,
                    Scheme = "bearer",
                    BearerFormat = "JWT",
                    Description = "JWT Bearer token.  POST /elsa/api/identity/login to get a token."
                });
                c.AddSecurityDefinition("ApiKey", new()
                {
                    Type   = Microsoft.OpenApi.Models.SecuritySchemeType.ApiKey,
                    In     = Microsoft.OpenApi.Models.ParameterLocation.Header,
                    Name   = "Authorization",
                    Description = "API Key authentication. Value format: 'ApiKey {key}'. Dev default: 'ApiKey 00000000-0000-0000-0000-000000000000'"
                });
                c.AddSecurityRequirement(new()
                {
                    [new() { Reference = new() { Type = Microsoft.OpenApi.Models.ReferenceType.SecurityScheme, Id = "Bearer" } }] = Array.Empty<string>(),
                    [new() { Reference = new() { Type = Microsoft.OpenApi.Models.ReferenceType.SecurityScheme, Id = "ApiKey"  } }] = Array.Empty<string>()
                });
            });

            // ── Razor Pages (for _Host.cshtml Blazor bootstrap page) ───────
            services.AddRazorPages(o =>
                o.Conventions.ConfigureFilter(new IgnoreAntiforgeryTokenAttribute()));

            // ── CORS ────────────────────────────────────────────────────────
            services.AddCors(o => o.AddDefaultPolicy(p =>
                p.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod()));

            // ── Authorization (fallback for Elsa module policies) ────────────
            // Some Elsa modules (Labels, Alterations) register FastEndpoints with named
            // authorization policies but don't add those policies to ASP.NET Core's registry.
            // ElsaFallbackAuthorizationPolicyProvider returns "RequireAuthenticatedUser" for
            // any unknown policy name so those endpoints don't throw HTTP 500.
            services.AddSingleton<IAuthorizationPolicyProvider, ElsaFallbackAuthorizationPolicyProvider>();

            // ── Elsa Workflow Engine ─────────────────────────────────────────
            services.AddElsa(elsa =>
            {
                // ── Identity & authentication ────────────────────────────────
                // Four supported auth modes, selected via appsettings Elsa:AuthType
                elsa.UseIdentity(identity =>
                {
                    identity.TokenOptions = opts =>
                    {
                        opts.SigningKey             = signingKey;
                        opts.AccessTokenLifetime    = TimeSpan.FromHours(8);
                        opts.RefreshTokenLifetime   = TimeSpan.FromDays(30);
                    };

                    switch (authType)
                    {
                        // ── Admin (Dev-only) ──────────────────────────────────
                        // Single hardcoded admin/admin account.  Never use in prod.
                        case "Admin":
                        default:
                            identity.UseAdminUserProvider();
                            break;

                        // ── Configuration-based ───────────────────────────────
                        // Users & roles defined in appsettings.json Elsa:Users / Elsa:Roles
                        case "ConfigurationBased":
                            identity.UseConfigurationBasedUserProvider(opts =>
                                config.GetSection("Elsa:Users").Bind(opts.Users));
                            identity.UseConfigurationBasedRoleProvider(opts =>
                                config.GetSection("Elsa:Roles").Bind(opts.Roles));
                            break;

                        // ── Store-based ───────────────────────────────────────
                        // Users, roles, and applications persisted in SQL Server
                        // via EF Core (IdentityElsaDbContext – same DB as workflows).
                        // On first run, StoreBasedSeeder creates the admin role + user
                        // from Elsa:StoreSeed in appsettings.  Afterwards manage users
                        // via /api/user-management/* or POST /elsa/api/identity/users.
                        case "StoreBased":
                            identity.UseEntityFrameworkCore(ef => ef.UseSqlServer(connStr));
                            identity.UseStoreBasedUserProvider();
                            identity.UseStoreBasedRoleProvider();
                            identity.UseStoreBasedApplicationProvider();
                            break;

                        // ── API Key only ──────────────────────────────────────
                        // No username / password login.  All callers must supply
                        // X-Api-Key: <Elsa:AdminApiKey> in every request.
                        case "ApiKeyOnly":
                            identity.UseAdminUserProvider();  // still needed internally
                            break;
                    }
                });

                // Default authentication wires up both JWT Bearer AND API-Key
                elsa.UseDefaultAuthentication(auth =>
                {
                    // API-key authentication:  X-Api-Key: <adminApiKey>
                    // Enables calling every Elsa API endpoint without a JWT token
                    auth.UseAdminApiKey();
                });

                // ── Persistence (SQL Server via EF Core) ─────────────────────
                elsa.UseWorkflowManagement(m =>
                    m.UseEntityFrameworkCore(ef => ef.UseSqlServer(connStr)));

                elsa.UseWorkflowRuntime(r =>
                    r.UseEntityFrameworkCore(ef => ef.UseSqlServer(connStr)));

                // ── Scheduling (Timer, Delay, Cron, StartAt activities) ───────
                elsa.UseScheduling();

                // ── Expression languages ──────────────────────────────────────
                elsa.UseJavaScript(js =>
                {
                    js.AllowClrAccess = true; // allow accessing .NET types in JS
                });
                elsa.UseLiquid();
                elsa.UseCSharp();

                // ── HTTP activities (SendHttpRequest, HttpEndpoint) ───────────
                elsa.UseHttp(http =>
                    http.ConfigureHttpOptions = opts =>
                        config.GetSection("Http").Bind(opts));

                // ── Workflow REST API (FastEndpoints) ─────────────────────────
                elsa.UseWorkflowsApi();

                // ── Labels (tag/search workflow definitions) ──────────────────
                // Uses in-memory store by default (no separate EF Core package in 3.5.x).
                // Labels are fast to query and don't require persistence between restarts.
                elsa.UseLabels();

                // ── Alterations (modify running workflow instances at runtime) ─
                // Uses in-memory store by default in 3.5.x.
                elsa.UseAlterations();

                // ── SQL activities (Elsa.Sql) ────────────────────────────────
                // Adds SqlQuery / SqlCommand / SqlSingleValue to the palette
                // under the "SQL" group.  One client is registered under the
                // stable name "Default" so workflow JSON stays provider-agnostic
                // (e.g. activity.Client = "Default").  Switch the active engine
                // by changing Elsa:SqlActivities:Provider in appsettings.json.
                //
                // The activity's ConnectionString input is supplied per-activity
                // in the workflow definition – typically read from a workflow
                // variable / input so it is NOT hard-coded in the palette.
                elsa.UseSql(sql =>
                {
                    sql.Clients = store =>
                    {
                        switch (sqlActivitiesProvider)
                        {
                            case "SqlServer":
                            default:
                                store.Register<Elsa.Sql.SqlServer.SqlServerClient>("Default");
                                break;
                            case "PostgreSql":
                                store.Register<Elsa.Sql.PostgreSql.PostgreSqlClient>("Default");
                                break;
                            case "MySql":
                                store.Register<Elsa.Sql.MySql.MySqlClient>("Default");
                                break;
                            case "Sqlite":
                                store.Register<Elsa.Sql.Sqlite.SqliteClient>("Default");
                                break;
                        }
                    };
                });
            });

            // ── StoreBased seeder ────────────────────────────────────────────
            // Seeds the initial admin role and user on first startup when no
            // users exist in the database.  Safe to leave registered for all
            // auth modes – the seeder skips itself when AuthType != "StoreBased".
            services.AddHostedService<StoreBasedSeeder>();

            var app = builder.Build();

            // ── Swagger UI (dev only) ────────────────────────────────────────
            if (app.Environment.IsDevelopment())
            {
                app.UseSwagger();
                app.UseSwaggerUI(c =>
                {
                    c.SwaggerEndpoint("/swagger/v1/swagger.json", "Elsa Workflow API v1");
                    c.RoutePrefix = "swagger";
                    c.DisplayRequestDuration();
                });
            }

            // ── Static files & Blazor WASM framework files ───────────────────
            app.UseBlazorFrameworkFiles();
            app.UseStaticFiles();

            // ── Core ASP.NET Core middleware ─────────────────────────────────
            app.UseHttpsRedirection();
            app.UseRouting();
            app.UseCors();
            app.UseAuthentication();
            app.UseAuthorization();

            // ── Custom MVC controllers ────────────────────────────────────────
            app.MapControllers();

            // ── Elsa Workflow APIs (FastEndpoints – must come after auth) ─────
            app.UseWorkflowsApi();

            // ── Elsa HTTP endpoint activities ─────────────────────────────────
            app.UseWorkflows();

            // ── Root redirect → Elsa Studio ───────────────────────────────────
            app.MapGet("/", context =>
            {
                context.Response.Redirect("/workflows");
                return Task.CompletedTask;
            });

            // ── Blazor fallback – serves _Host.cshtml for all unmatched routes ─
            // _Host.cshtml dynamically injects apiUrl + loads all required JS/CSS
            app.MapFallbackToPage("/_Host");

            app.Run();
        }
    }
}
