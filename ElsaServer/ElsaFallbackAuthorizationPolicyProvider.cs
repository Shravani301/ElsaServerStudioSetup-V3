using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

namespace ElsaServer;

/// <summary>
/// Fallback policy provider for Elsa module policies.
///
/// Some Elsa modules (e.g. Labels, Alterations) register FastEndpoints that reference
/// authorization policy names (e.g. "ListLabels", "CancelAlterationPlan") but don't
/// automatically add those named policies to ASP.NET Core's authorization registry.
///
/// Without this provider, any request hitting those endpoints throws:
///   System.InvalidOperationException: The AuthorizationPolicy named: '...' was not found.
///
/// This provider intercepts every policy-name lookup: if the policy is registered it uses it
/// as-is; if not it returns a simple "authenticated user" policy.  Elsa's own
/// PermissionAuthorizationHandler still runs on top, so permissions defined in appsettings
/// or the store are still enforced at the Elsa level.
/// </summary>
public sealed class ElsaFallbackAuthorizationPolicyProvider : IAuthorizationPolicyProvider
{
    private readonly DefaultAuthorizationPolicyProvider _inner;

    public ElsaFallbackAuthorizationPolicyProvider(IOptions<AuthorizationOptions> options)
        => _inner = new DefaultAuthorizationPolicyProvider(options);

    public Task<AuthorizationPolicy> GetDefaultPolicyAsync()
        => _inner.GetDefaultPolicyAsync();

    public Task<AuthorizationPolicy?> GetFallbackPolicyAsync()
        => _inner.GetFallbackPolicyAsync();

    public async Task<AuthorizationPolicy?> GetPolicyAsync(string policyName)
    {
        // Try the standard registry first (covers all policies registered in AddAuthorization)
        var policy = await _inner.GetPolicyAsync(policyName);
        if (policy is not null)
            return policy;

        // Unknown policy name – return "user must be authenticated".
        // Elsa's PermissionAuthorizationHandler still enforces its own permission checks
        // for users who are authenticated but lack the required permission.
        return new AuthorizationPolicyBuilder()
            .RequireAuthenticatedUser()
            .Build();
    }
}
