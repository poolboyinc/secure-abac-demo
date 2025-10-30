using Microsoft.AspNetCore.Mvc.RazorPages;
using Secure.Abac.Storage;

public class PoliciesModel : PageModel
{
    private readonly FilePolicyStore _store;
    public record Row(string Name, string Effect, string Target);

    public List<Row> Items { get; private set; } = new();

    public PoliciesModel(FilePolicyStore store) => _store = store;

    public void OnGet()
    {
        var b = _store.Get();
        if (b?.Policies == null) return;

        foreach (var p in b.Policies)
        {
            var tgt = p.Target is null
                ? "(none)"
                : string.Join(", ", p.Target.Select(kv =>
                    $"{kv.Key}=[{string.Join(",", ToList(kv.Value))}]"));

            Items.Add(new Row(p.Name, p.Effect, tgt));
        }

        static IEnumerable<string> ToList(object? o) =>
            o is System.Text.Json.JsonElement je && je.ValueKind == System.Text.Json.JsonValueKind.Array
                ? je.EnumerateArray().Select(e => e.ToString())
                : o is IEnumerable<object> eo ? eo.Select(x => x?.ToString() ?? "") 
                    : o is string s ? s.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                        : new[] { o?.ToString() ?? "" };
    }
}