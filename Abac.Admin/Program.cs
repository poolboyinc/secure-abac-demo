using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.Razor;
using Secure.Abac.Crypto;
using Secure.Abac.Engine;
using Secure.Abac.Storage;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorPages(options =>
{
    options.Conventions.AuthorizeFolder("/");
});

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.LoginPath = "/Login";
        o.LogoutPath = "/Logout";
        o.Cookie.Name = "AbacAdmin.Auth";
    });

builder.Services.AddAuthorization(o =>
{
    o.FallbackPolicy = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build();
});

var policyDir  = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "AbacDemo");
var keyDir    = Path.Combine(policyDir, "keys");
Directory.CreateDirectory(keyDir);

var policyStoreDir = policyDir; 
builder.Services.AddSingleton(new FilePolicyStore(policyStoreDir));
builder.Services.AddSingleton<IPolicyRepository>(sp => sp.GetRequiredService<FilePolicyStore>());

var app = builder.Build();

app.UseStaticFiles();
app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapRazorPages();

app.MapGet("/Login", async (HttpContext http) =>
{
    var html = @"<!doctype html><html><body>
        <h3>Admin login (demo)</h3>
        <form method='post' action='/Login'>
          <label>username: <input name='user' /></label><br/><br/>
          <label>password: <input name='pw' type='password' /></label><br/><br/>
          <button type='submit'>Login</button>
        </form>
        </body></html>";
    http.Response.ContentType = "text/html";
    await http.Response.WriteAsync(html);
}).AllowAnonymous();

app.MapPost("/Login", async (HttpContext http) =>
{
    var form = await http.Request.ReadFormAsync();
    var user = form["user"].ToString();
    var pw   = form["pw"].ToString();
    
    if (string.IsNullOrWhiteSpace(user) || string.IsNullOrWhiteSpace(pw))
    {
        return Results.Redirect("/Login");
    }

    var claims = new List<System.Security.Claims.Claim> {
        new(System.Security.Claims.ClaimTypes.Name, user)
    };
    var id = new System.Security.Claims.ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    await http.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new System.Security.Claims.ClaimsPrincipal(id));
    return Results.Redirect("/");
}).AllowAnonymous();

app.MapGet("/Logout", async (HttpContext http) =>
{
    await http.SignOutAsync();
    return Results.Redirect("/Login");
});

app.Run();
