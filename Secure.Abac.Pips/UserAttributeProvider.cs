using Secure.Abac.Authorization;
using Secure.Abac.Engine;

namespace Secure.Abac.Pips;

public sealed class UserAttributeProvider : IAttributeProvider
{
    public Task<IDictionary<string, object>> ResolveAsync(AccessRequest request, CancellationToken ct = default)
    {
        return Task.FromResult<IDictionary<string, object>>(new Dictionary<string, object>(request.Subject.Attributes, StringComparer.OrdinalIgnoreCase));
    }
}