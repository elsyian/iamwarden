# Privilege escalation in AWS IAM: reading policies like an attacker

Most IAM reviews ask one question of each policy: *is this too broad?* An attacker asks a
different one: *what can I turn this into?* The gap between those questions is where AWS privilege
escalation lives. A permission that looks narrow, such as `iam:PassRole` scoped to a handful of
roles or `iam:CreatePolicyVersion` on the team's own policy, can be the first step to full control
of an account. This article walks through how those paths work, why they slip through reviews, and
how [iamwarden](../README.md) decides whether one is real.

## IAM is a graph, not a list

An AWS account's permissions are not a set of independent documents. A user's effective access is
the union of its inline policies, its attached managed policies and the policies of every group it
belongs to, minus anything an explicit `Deny` removes. A role adds a second dimension: its trust
policy decides *who can become it*, while its permission policies decide *what it can do*. Services
add a third: Lambda, EC2, CloudFormation and Glue all run code *as a role you hand them*.

Put together, an account is a graph. The nodes are users, groups, roles and policies. The edges are
things like "can assume", "can modify", "can pass to a service" and "can create credentials for".
Privilege escalation is simply a path through that graph from a low-privileged node to one with
`Allow *` on `*`. Reviewing policies one at a time is like checking each road on a map without
noticing that two of them join up.

## The four families of escalation

Rhino Security Labs catalogued 21 IAM escalation methods in their research
["AWS IAM Privilege Escalation - Methods and Mitigation"](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/).
That catalogue is still the best map of the territory, and iamwarden implements all 21. They fall
into four families.

**1. Rewrite your own permissions.** If you can change a policy that applies to you, you can make
it say anything. The obvious forms are `iam:AttachUserPolicy` or `iam:PutUserPolicy` on yourself,
and the group equivalents on a group you belong to. The subtle forms are
`iam:CreatePolicyVersion` (publish a new *default* version of a customer-managed policy attached
to you) and `iam:SetDefaultPolicyVersion` (roll a policy back to an older version). The second one
is easy to miss because the dangerous content is not in the current policy at all: it sits in a
non-default version that someone left behind after a "temporary" admin grant. iamwarden reads
every version in `get-account-authorization-details` and only calls this path admin-level when a
non-default version really grants `*` on `*`.

**2. Become someone else.** `iam:CreateAccessKey` on another user gives you their credentials.
`iam:CreateLoginProfile` (for a user with no console password) and `iam:UpdateLoginProfile` (for
one that has one) give you their console session. `iam:AddUserToGroup` lets you join a more
powerful group. `iam:UpdateAssumeRolePolicy` lets you rewrite a role's trust policy to trust you,
after which `sts:AssumeRole` does the rest. None of these change *your* policies, which is part of
why they get past reviewers: the risk depends entirely on who the targets are. Creating keys for a
read-only user is a nuisance; creating keys for the user in the `Admins` group is game over.

**3. Borrow a service's role.** `iam:PassRole` is the most misunderstood permission in AWS. On its
own it does nothing, but combined with a service that runs code it lets you hand any role you are
allowed to pass to that code. `iam:PassRole` plus `lambda:CreateFunction` plus
`lambda:InvokeFunction` means "run arbitrary code as any role that trusts Lambda". The same shape
works with `ec2:RunInstances` (then read the instance profile's credentials from the metadata
service), `cloudformation:CreateStack`, `glue:CreateDevEndpoint` and Data Pipeline. Two details
decide whether such a path is real: the target role's trust policy must allow the service
principal (`lambda.amazonaws.com`), and the `Resource` on `iam:PassRole` must match that role's ARN.
`iam:PassRole` on `*` combined with any of these services is, in practice, a request for admin.

**4. Hijack something that already runs.** `lambda:UpdateFunctionCode` on an existing function and
`glue:UpdateDevEndpoint` on an existing endpoint skip `PassRole` entirely: the privileged role is
already attached, so you only need to replace the code or add your SSH key.

## Why these paths survive review

Three habits make escalation paths common in real accounts.

First, **wildcards in the wrong place.** `Resource: "*"` is often fine for read actions and
catastrophic for `iam:PassRole`, `iam:CreateAccessKey` or `iam:CreatePolicyVersion`. Policies are
frequently written by copying a working example and widening it until the error goes away.

Second, **`NotAction`.** A statement like `Allow` with `NotAction: ["iam:*", "organizations:*"]` on
`*` reads as "everything except IAM", and people stop there. But it still allows
`lambda:UpdateFunctionCode`, `sts:AssumeRole` and every action of every service AWS launches next
year. In iamwarden's example account, a contractor policy built this way has no IAM permissions at
all and still reaches admin through an existing Lambda function's execution role.

Third, **chains.** A user who can assume an "ops" role looks fine, and so does an ops role that can
edit its own inline policy if you think of it as a role only operators use. Together they are a
two-step path to admin. Reviews that look at one principal at a time rarely follow edges, which is
why iamwarden runs a breadth-first search over assume-role and takeover edges and reports the
shortest chain from each principal.

## Evaluating policies honestly

A tool that over-reports gets ignored, and one that under-reports is dangerous. The evaluation core
in iamwarden follows the parts of AWS's
[policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
that can be decided from identity policies alone:

- `Action` and `NotAction` match case-insensitively with `*` and `?` wildcards, so `IAM:passrole`,
  `iam:Pass*` and `*` all match `iam:PassRole`. ARNs in `Resource` match case-sensitively.
- `Statement`, `Action` and `Resource` can each be a string or a list, and both forms must behave
  identically. Small normalisation bugs here are a classic source of false negatives.
- An explicit `Deny` always wins, regardless of order. When asking "can this principal do X to *any*
  resource?", a `Deny` only blocks the answer if it covers every resource; a `Deny` on one ARN
  leaves the rest open.
- A `Condition` cannot be evaluated offline. Rather than guessing, the result becomes
  *conditional*, and an escalation path that depends on one is reported one severity lower with a
  note saying so.

Equally important is what the model leaves out. Service control policies, permissions boundaries
and session policies can all *remove* access, so iamwarden may overstate a principal that is
constrained by them; it notes boundaries when it sees one. It does not read KMS key policies or
Lambda resource policies. It treats policy variables such as `${aws:username}` as wildcards. These
gaps are listed in the README because an auditor needs to know where to look by hand.

## From finding to fix

Each escalation finding names the method, the concrete targets and the statements that grant it,
for example (abridged from the example account):

```text
user/carol.ci can escalate via PassRole to Lambda (invoke) (PE-15)
  targets: role/lambda-admin-exec (admin-equivalent)
  granted by: Allow iam:PassRole on * [CiDeployPolicy]
```

That is usually enough to choose the fix. Scope `iam:PassRole` to the specific application roles,
ideally with an `iam:PassedToService` condition. Remove `iam:CreatePolicyVersion` from anyone who
is not meant to administer IAM, and delete stale policy versions. Replace `NotAction` with an
explicit list. Give anyone who must manage IAM a
[permissions boundary](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
so that whatever they create cannot exceed it. Restrict role trust to specific principals, and for
GitHub Actions OIDC always pin the `token.actions.githubusercontent.com:sub` claim to a repository
and branch or environment.

Finally, run the check continuously. Escalation paths appear when someone ships a deployment role
on a Friday, not during an annual review. Exporting an account with read-only calls and running
`iamwarden scan --fail-on high` in a scheduled pipeline, with SARIF results in GitHub code scanning,
turns "we reviewed IAM last year" into "we would know by Monday".
