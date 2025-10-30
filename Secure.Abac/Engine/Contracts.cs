using Secure.Abac.Authorization;
using Secure.Abac.Policies;

namespace Secure.Abac.Engine;

public interface IPolicyDecisionPoint
{
    Task<Decision> EvaluateAsync(AccessRequest request, string policyName, CancellationToken ct = default);
}

public interface IAttributeProvider
{
    Task<IDictionary<string, object>> ResolveAsync(AccessRequest request, CancellationToken ct = default);
}

public interface IPolicyRepository
{
    Task<PolicyBundle> GetActiveBundleAsync(string tenant, CancellationToken ct = default);
}