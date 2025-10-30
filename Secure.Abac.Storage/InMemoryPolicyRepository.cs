using Secure.Abac.Engine;
using Secure.Abac.Policies;

namespace Secure.Abac.Storage;

public sealed class InMemoryPolicyRepository : IPolicyRepository
{
    private readonly Dictionary<string, PolicyBundle> _bundles = new(StringComparer.OrdinalIgnoreCase);

    public Task<PolicyBundle> GetActiveBundleAsync(string tenant, CancellationToken ct = default)
    {
        if (!_bundles.TryGetValue(tenant, out var b))
            throw new InvalidOperationException($"No policy bundle for tenant '{tenant}'.");
        return Task.FromResult(b);
    }

    public void Publish(string tenant, PolicyBundle bundle) => _bundles[tenant] = bundle;
    
    public PolicyBundle? Get(string tenant)
        => _bundles.TryGetValue(tenant, out var b) ? b : null;
}