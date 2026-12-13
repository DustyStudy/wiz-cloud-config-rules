package wiz

import future.keywords.if
import future.keywords.in

# field returns obj[pascal] if present and not null (false counts), else obj[camel]; undefined if neither.
field(obj, pascal, camel) := v if {
	v := obj[pascal]
	v != null
} else := v if {
	v := obj[camel]
}

# fieldd is field with a default when neither key exists or the value is null.
fieldd(obj, pascal, camel, d) := v if {
	v := field(obj, pascal, camel)
	v != null
} else := d

# Key metadata may be nested (DescribeKey response) or flat on the resource.
meta := fieldd(input, "KeyMetadata", "keyMetadata", input)

attr(pascal, camel) := fieldd(meta, pascal, camel, "")

# Automatic rotation only applies to enabled, customer managed, symmetric keys with KMS-generated material.
scope := [
	["KeyManager", "keyManager", "CUSTOMER"],
	["KeyState", "keyState", "Enabled"],
	["KeySpec", "keySpec", "SYMMETRIC_DEFAULT"],
	["Origin", "origin", "AWS_KMS"],
]

# Fail closed: a key is skipped only when its metadata shows it out of scope; a missing attribute is not.
out_of_scope if {
	some [pascal, camel, want] in scope
	v := attr(pascal, camel)
	is_string(v) # a value of another type is unreadable, so the key stays in scope
	t := upper(trim_space(v))
	t != ""
	t != upper(want)
}

eligible if not out_of_scope

rotation_enabled := fieldd(input, "KeyRotationEnabled", "keyRotationEnabled", false)

# AWS defaults the rotation period to 365 days when rotation is enabled without one.
period := fieldd(input, "RotationPeriodInDays", "rotationPeriodInDays", 365)

# A supplied period that is not a number fails rather than falling through to pass.
period_ok if {
	not is_boolean(period) # to_number(true) is 1
	to_number(period) <= 365
}

default result := "pass"

result := "skip" if {
	not eligible
} else := "fail" if {
	rotation_enabled != true
} else := "fail" if {
	not period_ok
}

currentConfiguration := "Automatic key rotation is disabled." if {
	result == "fail"
	rotation_enabled != true
} else := sprintf("Key rotation period is %v days.", [period]) if {
	result == "fail"
}

expectedConfiguration := "Automatic key rotation is enabled with a period of 365 days or less."
