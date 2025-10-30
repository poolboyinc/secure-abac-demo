using Secure.Abac.Authorization;
using Secure.Abac.Engine;
using Secure.Abac.Policies;
using Xunit;

namespace Secure.Abac.Tests;

public class OperatorTests
{
    private static async Task<Decision> EvalAsync(PolicyRule rule, object raw, string op, object rhs)
    {
        var bundle = new PolicyBundle
        {
            Tenant = "default",
            Combining = CombiningAlgorithm.DenyOverrides,
            Policies = new()
            {
                new Policy { Name = "P", Effect = "Permit", Rules = rule, Target = null }
            }
        };

        var repo = new FakeRepo(bundle);
        var pdp = new PolicyDecisionPoint(repo, Array.Empty<IAttributeProvider>());

        var attrs = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase)
        {
            ["x"] = raw
        };

        var req = new AccessRequest(
            new Subject("s", new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase)),
            new Resource("r", "id", new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase) { ["tenantId"] = "default" }),
            new ActionVerb("a"),
            new EnvironmentContext(new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase))
        );
        
        var decision = await pdp.EvaluateAsync(req, "*");
        return decision;
    }

    private sealed class FakeRepo : IPolicyRepository
    {
        private readonly PolicyBundle _b;
        public FakeRepo(PolicyBundle b) { _b = b; }
        public Task<PolicyBundle> GetActiveBundleAsync(string tenant, CancellationToken ct = default) => Task.FromResult(_b);
    }

    [Fact]
    public async Task Gte_FailsClosed_OnNonNumeric()
    {
        var rule = new PolicyRule { Attribute = "x", Operator = "gte", Value = 5 };
        var bundle = new PolicyBundle
        {
            Tenant = "default",
            Policies = new() { new Policy { Name = "P", Effect = "Permit", Rules = rule } }
        };
        var repo = new FakeRepo(bundle);
        var pdp = new PolicyDecisionPoint(repo, Array.Empty<IAttributeProvider>());
        var req = new AccessRequest(
            new Subject("s", new Dictionary<string, object> { }),
            new Resource("r", "id", new Dictionary<string, object> { ["tenantId"] = "default", ["x"] = "NOT_A_NUMBER" }),
            new ActionVerb("a"),
            new EnvironmentContext(new Dictionary<string, object>())
        );
        var d = await pdp.EvaluateAsync(req, "*");
        Assert.True(d.Effect != DecisionEffect.Permit);
    }

    [Fact]
    public async Task Between_Time_Array_Range_Works()
    {
        var rule = new PolicyRule { Attribute = "env.time", Operator = "between", Value = new[] { "09:00", "17:00" } };
        var b = new PolicyBundle { Tenant = "default", Policies = new() { new Policy { Name = "P", Effect = "Permit", Rules = rule } } };
        var repo = new FakeRepo(b);
        var pdp = new PolicyDecisionPoint(repo, Array.Empty<IAttributeProvider>());
        var req = new AccessRequest(
            new Subject("s", new Dictionary<string, object>()),
            new Resource("r", "id", new Dictionary<string, object> { ["tenantId"] = "default" }),
            new ActionVerb("a"),
            new EnvironmentContext(new Dictionary<string, object> { ["env.time"] = "10:15" })
        );
        var d = await pdp.EvaluateAsync(req, "*");
        Assert.Equal(DecisionEffect.Permit, d.Effect);
    }

    [Fact]
    public async Task Equals_Typed_Number_Works()
    {
        var rule = new PolicyRule { Attribute = "x", Operator = "equals", Value = 5 };
        var b = new PolicyBundle { Tenant = "default", Policies = new() { new Policy { Name = "P", Effect = "Permit", Rules = rule } } };
        var repo = new FakeRepo(b);
        var pdp = new PolicyDecisionPoint(repo, Array.Empty<IAttributeProvider>());
        var req = new AccessRequest(
            new Subject("s", new Dictionary<string, object>()),
            new Resource("r", "id", new Dictionary<string, object> { ["tenantId"] = "default", ["x"] = 5 }),
            new ActionVerb("a"),
            new EnvironmentContext(new Dictionary<string, object>())
        );
        var d = await pdp.EvaluateAsync(req, "*");
        Assert.Equal(DecisionEffect.Permit, d.Effect);
    }
}
