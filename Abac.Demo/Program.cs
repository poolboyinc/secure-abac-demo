using Secure.Abac.Storage;
using Secure.Abac.Pips;
using Secure.Abac.Engine;
using Secure.Abac.AspNet;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authentication.Cookies;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.LoginPath = "/login";
        o.LogoutPath = "/logout";
        o.AccessDeniedPath = "/denied";
    });

builder.Services.AddAuthorization(o =>
{
    o.AddPolicy("Doc.Read", p => p.Requirements.Add(new PolicyRequirement("Doc.Read")));
});

var policyDir  = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "AbacDemo");
var keyDir     = Path.Combine(policyDir, "keys");
var pubPath    = Path.Combine(keyDir, "policy.pub.pem");
var auditPath  = Path.Combine(policyDir, "audit.log");

Console.WriteLine($"[DEMO] Using policy directory: {policyDir}");
Console.WriteLine($"[DEMO] Public key     : {pubPath}");
Console.WriteLine($"[DEMO] Audit log      : {auditPath}");

builder.Services.AddSingleton(new FilePolicyStore(policyDir, pubPath));
builder.Services.AddSingleton<IPolicyRepository>(sp => sp.GetRequiredService<FilePolicyStore>());
builder.Services.AddSingleton<IAuditSink>(new Secure.Abac.Storage.JsonFileAuditSink(auditPath));

builder.Services.AddSingleton<IPolicyDecisionPoint>(sp =>
    new PolicyDecisionPoint(
        sp.GetRequiredService<IPolicyRepository>(),
        sp.GetServices<IAttributeProvider>(),
        sp.GetService<IAuditSink>()  
    )
);

builder.Services.AddSingleton<IAttributeProvider, UserAttributeProvider>();
builder.Services.AddSingleton<IAttributeProvider, ResourceAttributeProvider>();
builder.Services.AddSingleton<IAttributeProvider, EnvironmentAttributeProvider>();
builder.Services.AddSingleton<IAttributeProvider, ActionAttributeProvider>();
builder.Services.AddSingleton<IAuthorizationHandler, PolicyAuthorizationHandler>();
builder.Services.AddHttpContextAccessor();

var app = builder.Build();

app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", () => "ABAC Demo is running. Policies are loaded from shared file.").AllowAnonymous();

app.MapGet("/whoami", (ClaimsPrincipal user) =>
{
    var name = user.Identity?.IsAuthenticated == true ? user.Identity?.Name : "anonymous";
    var roles = string.Join(",", user.FindAll("role").Select(c => c.Value));
    return Results.Json(new { name, roles });
}).AllowAnonymous();

app.MapGet("/login/{role}/{clearance?}", async (HttpContext http, string role, int? clearance) =>
{
    var claims = new List<Claim>
    {
        new("sub", Guid.NewGuid().ToString()),
        new(ClaimTypes.Name, $"demo-{role.ToLower()}"),
        new("role", role),
        new("clearance", (clearance ?? 1).ToString()) 
    };

    var id = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    await http.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(id));
    return Results.Redirect("/whoami");
}).AllowAnonymous();

app.MapGet("/logout", async (HttpContext http) =>
{
    await http.SignOutAsync();
    return Results.Redirect("/");
}).AllowAnonymous();

app.MapGet("/denied", () => Results.Text("Access denied")).AllowAnonymous();

app.MapGet("/docs/{id}", async (HttpContext http, IPolicyDecisionPoint pdp, string id) =>
{
    var user = http.User;
    var userId = user.FindFirst("sub")?.Value ?? user.Identity?.Name ?? "anonymous";
    var roles = user.FindAll("role").Select(c => c.Value).ToArray();
    var clrClaim = user.FindFirst("clearance")?.Value;
    int clr = 0; int.TryParse(clrClaim, out clr);
    
    var q = http.Request.Query;
    var tenant = q.TryGetValue("tenant", out var tvals) ? tvals.ToString() : "default";
    var clsStr = q.TryGetValue("cls", out var cvs) ? cvs.ToString() : "1";
    int classification = 1; int.TryParse(clsStr, out classification);

    var subject = new Secure.Abac.Authorization.Subject(userId, new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase)
    {
        ["user.id"] = userId,
        ["user.roles"] = roles,
        ["user.mfa"] = user.HasClaim("mfa", "true"),
        ["user.clearance"] = clr,
        ["tenantId"] = tenant
    });

    var resource = new Secure.Abac.Authorization.Resource("document", id, new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase)
    {
        ["resource.type"] = "document",
        ["resource.id"] = id,
        ["resource.classification"] = classification,
        ["tenantId"] = tenant
    });

    var envAttrs = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
    if (http.Connection.RemoteIpAddress is not null) envAttrs["env.ip"] = http.Connection.RemoteIpAddress.ToString();
    envAttrs["env.time"] = DateTimeOffset.UtcNow.ToString("HH:mm");

    var env = new Secure.Abac.Authorization.EnvironmentContext(envAttrs);

    var request = new Secure.Abac.Authorization.AccessRequest(subject, resource, new Secure.Abac.Authorization.ActionVerb("invoke"), env);
    
    var decision = await pdp.EvaluateAsync(request, "Doc.Read");
    
    if (decision.Effect == Secure.Abac.Authorization.DecisionEffect.Permit)
    {
        var txt = $"Document {id} content (secured). Classification={classification}";
        http.Response.Headers["X-ABAC-Decision"] = "Permit";
        http.Response.Headers["X-ABAC-Reason"] = decision.Reason ?? "";
        if (decision.Trace is not null) http.Response.Headers["X-ABAC-Trace"] = string.Join(" | ", decision.Trace);

        return Results.Text(txt);
    }
    else
    {
        var body = new
        {
            decision = decision.Effect.ToString(),
            reason = decision.Reason,
            trace = decision.Trace
        };
        return Results.Json(body, statusCode: 403);
    }
}).AllowAnonymous();

app.MapGet("/evaluate/http", async (HttpContext http, IPolicyDecisionPoint pdp) =>
{
    var user = http.User;
    var userId = user.FindFirst("sub")?.Value ?? user.Identity?.Name ?? "anonymous";
    var roles = user.FindAll("role").Select(c => c.Value).ToArray();
    var clrClaim = user.FindFirst("clearance")?.Value;
    int clr = 0; int.TryParse(clrClaim, out clr);

    var q = http.Request.Query;
    var tenant = q.TryGetValue("tenant", out var tvals) ? tvals.ToString() : "default";
    var policy = q.TryGetValue("policy", out var pvals) ? pvals.ToString() : "*";

    var subject = new Secure.Abac.Authorization.Subject(userId, new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase)
    {
        ["user.id"] = userId,
        ["user.roles"] = roles,
        ["user.clearance"] = clr,
        ["tenantId"] = tenant
    });

    var resource = new Secure.Abac.Authorization.Resource("document", q.TryGetValue("id", out var idvals) ? idvals.ToString() : "current", new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase)
    {
        ["resource.type"] = "document",
        ["resource.id"] = q.TryGetValue("id", out var idvals2) ? idvals2.ToString() : "current",
        ["resource.classification"] = q.TryGetValue("cls", out var cvs) ? int.TryParse(cvs.ToString(), out var c) ? c : 1 : 1,
        ["tenantId"] = tenant
    });

    var envAttrs = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
    if (http.Connection.RemoteIpAddress is not null) envAttrs["env.ip"] = http.Connection.RemoteIpAddress.ToString();
    envAttrs["env.time"] = DateTimeOffset.UtcNow.ToString("HH:mm");

    var env = new Secure.Abac.Authorization.EnvironmentContext(envAttrs);

    var request = new Secure.Abac.Authorization.AccessRequest(subject, resource, new Secure.Abac.Authorization.ActionVerb("invoke"), env);

    var decision = await pdp.EvaluateAsync(request, string.IsNullOrWhiteSpace(policy) ? "*" : policy);

    return Results.Json(decision);
}).AllowAnonymous();

app.MapGet("/audit", (HttpContext http) =>
{
    var policyDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "AbacDemo");
    var auditPath = Path.Combine(policyDir, "audit.log");
    if (!System.IO.File.Exists(auditPath)) return Results.Json(new { error = "No audit log yet" });
    
    var q = http.Request.Query;
    int lines = 200;
    if (q.TryGetValue("lines", out var lv)) int.TryParse(lv.ToString(), out lines);
    
    var result = ReadLastLines(auditPath, lines);
    return Results.Json(result);
}).AllowAnonymous();

static IEnumerable<object> ReadLastLines(string path, int n)
{
    var lines = new List<string>();
    using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
    using var sr = new StreamReader(fs);
    while (!sr.EndOfStream)
        lines.Add(sr.ReadLine() ?? "");

    var tail = lines.Skip(Math.Max(0, lines.Count - n)).ToArray();

    foreach (var l in tail)
    {
        if (string.IsNullOrWhiteSpace(l))
            continue;

        object? parsed = null;
        try
        {
            parsed = System.Text.Json.JsonSerializer.Deserialize<object>(l);
        }
        catch
        {

        }

        yield return parsed ?? new { raw = l };
    }
}



app.MapGet("/debug/policy", (Secure.Abac.Storage.FilePolicyStore store) =>
{
    var bundle = store.Get();
    return Results.Json(bundle);
}).AllowAnonymous();

app.Run();
