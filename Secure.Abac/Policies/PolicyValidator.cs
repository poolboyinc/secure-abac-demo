using FluentValidation;

namespace Secure.Abac.Policies;

public class PolicyBundleValidator : AbstractValidator<PolicyBundle>
{
    public PolicyBundleValidator()
    {
        RuleFor(b => b.Policies).NotEmpty();
        RuleForEach(b => b.Policies).ChildRules(p =>
        {
            p.RuleFor(x => x.Name).NotEmpty();
            p.RuleFor(x => x.Effect).Must(e => e is "Permit" or "Deny");
        });
    }
}