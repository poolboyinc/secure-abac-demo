using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Secure.Abac.Authorization;
using Secure.Abac.Engine;

namespace Secure.Abac.AspNet;

public sealed class PolicyAuthorizationHandler : AuthorizationHandler<PolicyRequirement>
{
    private readonly IPolicyDecisionPoint _pdp;
    private readonly IHttpContextAccessor _http;

    public PolicyAuthorizationHandler(IPolicyDecisionPoint pdp, IHttpContextAccessor http)
    {
        _pdp = pdp;
        _http = http;
    }

    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, PolicyRequirement requirement)
    {
        var http = _http.HttpContext;

        var tenantId = http?.Request.Query["tenant"].ToString();
        if (string.IsNullOrWhiteSpace(tenantId)) tenantId = "default";
        var userId = context.User.FindFirst("sub")?.Value ?? context.User.Identity?.Name ?? "anonymous";
        var roles  = context.User.FindAll("role").Select(c => c.Value).ToArray();
        
        var clrClaim = context.User.FindFirst("clearance")?.Value;
        int clr = 0; int.TryParse(clrClaim, out clr);

        var subject = new Subject(userId, new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase)
        {
            ["user.id"]    = userId,
            ["user.roles"] = roles,
            ["user.mfa"]   = context.User.HasClaim("mfa", "true"),
            ["user.clearance"] = clr,
            ["tenantId"]   = tenantId
        });

        var httpCtx = _http.HttpContext;
        
        int classification = 1;
        if (httpCtx?.Request.Query.TryGetValue("cls", out var vals) == true)
            int.TryParse(vals.ToString(), out classification);

        var resource = new Resource("document", "current", new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase)
        {
            ["resource.type"]          = "document",
            ["resource.classification"] = classification
        });

        var envAttrs = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        if (http?.Connection.RemoteIpAddress is not null)
            envAttrs["env.ip"] = http.Connection.RemoteIpAddress.ToString();

        var env = new EnvironmentContext(envAttrs);

        var request  = new AccessRequest(subject, resource, new ActionVerb("invoke"), env);
        var decision = await _pdp.EvaluateAsync(request, requirement.PolicyName);

        if (decision.Effect == DecisionEffect.Permit)
            context.Succeed(requirement);
    }
}