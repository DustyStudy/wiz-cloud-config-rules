# Deploy to a Wiz tenant

The rules have not run in a Wiz tenant yet, so do the [first-use check](#confirm-on-first-use-in-a-tenant)
before you rely on a result.

## Paste into the Wiz UI

1. Create a custom Cloud Configuration Rule.
2. Paste the rule's `policy.rego`. Each file is self-contained.
3. Set the native type, severity, description and remediation from the rule's
   `rule.yaml`.

## Deploy with Terraform

Start from the provider and module block in the [Quick start](../README.md#load-the-rules-into-wiz). By default the
module assesses every account; set `scope_account_ids` to pilot on a few.

The module uses the official provider, `tf.app.wiz.io/wizsec/wiz` 1.x from
1.28 (`~> 1.28`), and needs a Wiz service account with `create:cloud_configuration`,
`read:cloud_configuration`, `update:cloud_configuration` and
`delete:cloud_configuration`.

| Variable | Default | Purpose |
|---|---|---|
| `exclude_rules` | `[]` | Rule IDs to leave out |
| `scope_account_ids` | `null` (all) | Limit the rules to these Wiz cloud accounts |
| `function_as_control` | `false` | Also create Issues, not only Configuration Findings |
| `name_prefix` | `"Custom - "` | Tell these rules apart from built-ins |
| `native_type_overrides` | `{}` | Replace a rule's native types, keyed by rule ID |

Each rule gets three tags: `source = wiz-cloud-config-rules`, `rule_id`, and
`nist-800-53` with the rule's controls.

## Confirm on first use in a tenant

About five minutes.

1. In the rule editor, check the native type for each resource. The names in
   `rule.yaml` (`bucket`, `key`, `securityGroup`, `instance`, `trail`, `role`,
   `DBInstance`, `volume`, `logGroup`)
   follow public examples; put any correction in `native_type_overrides`.
2. Run each rule's built-in test against one real resource and compare field
   names. Rules accept AWS API PascalCase and lowerCamel keys. If one object
   carries the same field in both spellings with different values, the
   PascalCase value is used when it is not null. A passing PascalCase value
   therefore hides a failing lowerCamel one. No AWS API returns both; if a Wiz
   input does, pass one spelling per object.
3. Apply with `scope_account_ids` set to one account. The provider marks
   this argument Optional and Computed, so deleting it later may keep the
   pilot scope in state. After widening, check the rule's scope in Wiz; if it
   did not change, run `terraform apply -replace` on the rule.
4. Review the findings before turning on `function_as_control`.
