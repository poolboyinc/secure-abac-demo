using Secure.Abac.Authorization;
using Secure.Abac.Engine;

namespace Secure.Abac.Pips;

public sealed class ResourceAttributeProvider : IAttributeProvider
{
    public Task<IDictionary<string, object>> ResolveAsync(AccessRequest request, CancellationToken ct = default)
        => Task.FromResult<IDictionary<string, object>>(new Dictionary<string, object>(request.Resource.Attributes, StringComparer.OrdinalIgnoreCase)
        {
            ["resource.type"] = request.Resource.Type
        });
}