package data

import (
	"strings"
	"testing"

	"github.com/gemaraproj/go-gemara"

	d "github.com/revanite-io/pvtr-aws-s3/data"
)

type stepCase struct {
	name        string
	payload     d.Payload
	wantResult  gemara.Result
	wantMessage string // part of the message
}

// runStepCases runs the cases, and checks that the step reports Unknown for a
// malformed payload.
func runStepCases(t *testing.T, step gemara.AssessmentStep, cases []stepCase) {
	t.Helper()
	if result, _, _ := step("not a payload"); result != gemara.Unknown {
		t.Errorf("malformed payload: got %v, want Unknown", result)
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			result, message, _ := step(tt.payload)
			if result != tt.wantResult {
				t.Errorf("got %v, want %v (%s)", result, tt.wantResult, message)
			}
			if !strings.Contains(message, tt.wantMessage) {
				t.Errorf("message %q does not contain %q", message, tt.wantMessage)
			}
		})
	}
}

func TestTransitSteps(t *testing.T) {
	with := func(policy d.BucketPolicyData) d.Payload { return d.Payload{BucketPolicy: &policy} }
	runStepCases(t, BucketPolicyEnforcesSSL, []stepCase{
		{"denied", with(d.BucketPolicyData{HasSSLOnlyPolicy: true}), gemara.Passed, ""},
		{"not denied", with(d.BucketPolicyData{RequiresTLS13: true}), gemara.Failed, "plain HTTP"},
		{"unreadable policy", d.Payload{}, gemara.NeedsReview, "could not read"},
	})
	runStepCases(t, OnlyTls13Allowed, []stepCase{
		{"denied", with(d.BucketPolicyData{RequiresTLS13: true}), gemara.Passed, ""},
		{"not denied", with(d.BucketPolicyData{HasSSLOnlyPolicy: true}), gemara.Failed, "TLS 1.2"},
		{"unreadable policy", d.Payload{}, gemara.NeedsReview, "could not read"},
	})
	runStepCases(t, SshNotOffered, []stepCase{{"any bucket", d.Payload{}, gemara.NotApplicable, ""}})
}

func TestEncryptionSteps(t *testing.T) {
	with := func(algorithm string, key *string) d.Payload {
		return d.Payload{Encryption: &d.EncryptionData{SSEAlgorithm: &algorithm, KMSMasterKeyID: key}}
	}
	s3Managed := with("AES256", nil)
	byAlias := with("aws:kms", ptr("arn:aws:kms:us-east-1:123456789012:alias/my-key"))

	runStepCases(t, EncryptedAtRest, []stepCase{{"any bucket", s3Managed, gemara.Passed, "before January 5, 2023"}})
	runStepCases(t, KeyAlgorithmCurrent, []stepCase{{"any bucket", s3Managed, gemara.Passed, "AES-256"}})
	runStepCases(t, CustomerManagedKeyUsed, []stepCase{
		{"S3 managed", s3Managed, gemara.Failed, "keys that S3 manages"},
		{"KMS without a key", with("aws:kms", nil), gemara.Failed, "AWS manages"},
		{"AWS managed alias", with("aws:kms", ptr("alias/aws/s3")), gemara.Failed, "AWS manages"},
		{"AWS managed alias ARN", with("aws:kms:dsse", ptr("arn:aws:kms:us-east-1:123456789012:alias/aws/s3")), gemara.Failed, "AWS manages"},
		{"customer managed alias", byAlias, gemara.Passed, "checked only the default key"},
		{"key id", with("aws:kms", ptr("arn:aws:kms:us-east-1:123456789012:key/abc")), gemara.NeedsReview, "key/abc"},
		{"unreadable", d.Payload{}, gemara.NeedsReview, "could not read"},
	})
	if _, _, confidence := CustomerManagedKeyUsed(byAlias); confidence != gemara.Medium {
		t.Errorf("customer managed alias: got confidence %v, want Medium", confidence)
	}
	for _, step := range []gemara.AssessmentStep{KeyRotationReview, KeyAccessReview} {
		runStepCases(t, step, []stepCase{
			{"S3 managed", s3Managed, gemara.NeedsReview, "keys that S3 manages"},
			{"KMS", byAlias, gemara.NeedsReview, "does not read KMS"},
			{"unreadable", d.Payload{}, gemara.NeedsReview, "does not read KMS"},
		})
	}
}

func TestPublicAccessSteps(t *testing.T) {
	policy := func(public bool) *d.BucketPolicyData { return &d.BucketPolicyData{IsPublic: &public} }
	grants := func(permissions ...string) *d.ACLData {
		acl := &d.ACLData{}
		for _, permission := range permissions {
			acl.PublicGrants = append(acl.PublicGrants, d.ACLGrant{Grantee: "AllUsers", Permission: permission})
		}
		return acl
	}
	block := func(acls, policies bool) *d.PublicAccessBlockData {
		return &d.PublicAccessBlockData{IgnorePublicAcls: &acls, RestrictPublicBuckets: &policies}
	}
	// Allows anyone that meets a condition, such as an IP range.
	conditional := func(public *bool) *d.BucketPolicyData {
		return &d.BucketPolicyData{IsPublic: public, AllowsEveryone: true}
	}
	disabled := &d.ACLData{Disabled: true, PublicGrants: grants("FULL_CONTROL").PublicGrants}

	type results struct{ read, modify, list gemara.Result }
	const passed, failed, review = gemara.Passed, gemara.Failed, gemara.NeedsReview
	tests := []struct {
		name    string
		payload d.Payload
		want    results
	}{
		{"nothing readable", d.Payload{}, results{review, review, review}},
		{"blocked", d.Payload{PublicAccessBlock: block(true, true), BucketPolicy: policy(true), ACL: grants("FULL_CONTROL")}, results{passed, passed, passed}},
		{"blocked, policy status unreadable", d.Payload{PublicAccessBlock: block(true, true), BucketPolicy: &d.BucketPolicyData{}}, results{passed, passed, passed}},
		{"blocked, policy unreadable", d.Payload{PublicAccessBlock: block(true, true)}, results{review, review, review}},
		{"anyone in a network", d.Payload{BucketPolicy: conditional(ptr(false)), ACL: disabled}, results{review, review, review}},
		{"anyone in a network, blocked", d.Payload{PublicAccessBlock: block(true, true), BucketPolicy: conditional(ptr(false))}, results{review, review, review}},
		{"anyone in a network, blocked, status unreadable", d.Payload{PublicAccessBlock: block(true, true), BucketPolicy: conditional(nil)}, results{review, review, review}},
		{"public policy for anyone", d.Payload{BucketPolicy: conditional(ptr(true)), ACL: disabled}, results{failed, review, review}},
		{"public policy for anyone, blocked", d.Payload{PublicAccessBlock: block(true, true), BucketPolicy: conditional(ptr(true))}, results{passed, passed, passed}},
		{"no public policy, ACLs disabled", d.Payload{BucketPolicy: policy(false), ACL: disabled}, results{passed, passed, passed}},
		{"no public policy, public ACLs ignored", d.Payload{PublicAccessBlock: block(true, false), BucketPolicy: policy(false)}, results{passed, passed, passed}},
		{"no public policy, object ACLs possible", d.Payload{BucketPolicy: policy(false), ACL: grants()}, results{review, review, passed}},
		{"public policy", d.Payload{PublicAccessBlock: block(true, false), BucketPolicy: policy(true)}, results{failed, review, review}},
		{"unknown policy status", d.Payload{BucketPolicy: &d.BucketPolicyData{}, ACL: disabled}, results{review, review, review}},
		{"policies blocked, ACL unreadable", d.Payload{PublicAccessBlock: block(false, true), BucketPolicy: policy(false)}, results{review, review, review}},
		{"public read ACL", d.Payload{PublicAccessBlock: block(false, true), BucketPolicy: policy(false), ACL: grants("READ")}, results{failed, review, failed}},
		{"public write ACL", d.Payload{PublicAccessBlock: block(false, true), BucketPolicy: policy(false), ACL: grants("WRITE")}, results{failed, failed, passed}},
		{"public ACL read", d.Payload{PublicAccessBlock: block(false, true), BucketPolicy: policy(false), ACL: grants("READ_ACP")}, results{failed, review, passed}},
		{"public ACL change", d.Payload{PublicAccessBlock: block(false, true), BucketPolicy: policy(false), ACL: grants("WRITE_ACP")}, results{failed, failed, passed}},
		{"public full control", d.Payload{PublicAccessBlock: block(false, true), BucketPolicy: policy(false), ACL: grants("FULL_CONTROL")}, results{failed, failed, failed}},
	}
	for _, tt := range tests {
		runStepCases(t, AnonymousReadRefused, []stepCase{{tt.name + ", read", tt.payload, tt.want.read, ""}})
		runStepCases(t, AnonymousModificationRefused, []stepCase{{tt.name + ", modify", tt.payload, tt.want.modify, ""}})
		runStepCases(t, AnonymousListingRefused, []stepCase{{tt.name + ", list", tt.payload, tt.want.list, ""}})
	}
	runStepCases(t, AnonymousReadRefused, []stepCase{
		{"names the grant", d.Payload{PublicAccessBlock: block(false, true), BucketPolicy: policy(false), ACL: grants("READ")}, failed, "the bucket's ACL gives READ to AllUsers"},
	})
}

func TestDataEventSteps(t *testing.T) {
	trails := func(trails d.CloudTrailData, accessLogs *d.LoggingData) d.Payload {
		return d.Payload{CloudTrail: &trails, Logging: accessLogs}
	}
	off, on := &d.LoggingData{}, &d.LoggingData{Enabled: true, TargetBucket: ptr("logs")}
	other := func(own string) []stepCase {
		return []stepCase{
			{"no trail, access logs off", trails(d.CloudTrailData{}, off), gemara.Failed, "Server access logs are off"},
			{"no trail, access logs on", trails(d.CloudTrailData{}, on), gemara.NeedsReview, "Server access logs go to logs"},
			{"no trail, access logs unreadable", trails(d.CloudTrailData{}, nil), gemara.NeedsReview, "could not read the server access logging settings"},
			{"a trail unreadable", trails(d.CloudTrailData{Incomplete: true}, off), gemara.NeedsReview, "could not read all CloudTrail trails"},
			{"trails unreadable", d.Payload{Logging: off}, gemara.NeedsReview, "could not read all CloudTrail trails"},
			{"deletions only", trails(d.CloudTrailData{DeletionsTrail: "arn:d"}, off), gemara.Failed, own},
		}
	}
	runStepCases(t, DataChangesLogged, append(other("object changes"),
		stepCase{"writes", trails(d.CloudTrailData{WritesTrail: "arn:w", Incomplete: true}, off), gemara.Passed, "arn:w"},
		stepCase{"reads only", trails(d.CloudTrailData{ReadsTrail: "arn:r"}, off), gemara.Failed, ""},
	))
	for _, step := range []gemara.AssessmentStep{DataReadsLogged, EnumerationLogged} {
		runStepCases(t, step, append(other("object reads"),
			stepCase{"reads", trails(d.CloudTrailData{ReadsTrail: "arn:r"}, off), gemara.Passed, "arn:r"},
			stepCase{"writes only", trails(d.CloudTrailData{WritesTrail: "arn:w"}, off), gemara.Failed, ""},
		))
	}
	runStepCases(t, AdminActivityLogged, []stepCase{
		{"writes", trails(d.CloudTrailData{WritesTrail: "arn:w"}, off), gemara.Passed, "arn:w"},
		{"deletions and reads only", trails(d.CloudTrailData{DeletionsTrail: "arn:d", ReadsTrail: "arn:r"}, off), gemara.NeedsReview, "leaves out changes to the settings of objects"},
		{"trails unreadable", d.Payload{}, gemara.NeedsReview, "90 days"},
	})
}

func TestLogsKeptElsewhere(t *testing.T) {
	with := func(accessLogBucket string, trails *d.CloudTrailData) d.Payload {
		logging := &d.LoggingData{}
		if accessLogBucket != "" {
			logging = &d.LoggingData{Enabled: true, TargetBucket: &accessLogBucket}
		}
		return d.Payload{BucketName: "b", Logging: logging, CloudTrail: trails}
	}
	runStepCases(t, LogsKeptElsewhere, []stepCase{
		{"own access logs", with("b", nil), gemara.Failed, "server access logs"},
		{"own trail", with("logs", &d.CloudTrailData{LogBuckets: []string{"trails", "b"}, Incomplete: true}), gemara.Failed, "CloudTrail"},
		{"other buckets", with("logs", &d.CloudTrailData{LogBuckets: []string{"trails"}}), gemara.Passed, "other exports"},
		{"access logs off", with("", &d.CloudTrailData{}), gemara.Passed, ""},
		{"trails unreadable", with("logs", nil), gemara.NeedsReview, ""},
		{"a trail unreadable", with("logs", &d.CloudTrailData{Incomplete: true}), gemara.NeedsReview, ""},
		{"access logs unreadable", d.Payload{BucketName: "b", CloudTrail: &d.CloudTrailData{}}, gemara.NeedsReview, ""},
	})
}

func TestReplicationAndBackupSteps(t *testing.T) {
	classes := func(classes ...string) d.Payload {
		return d.Payload{Lifecycle: &d.LifecycleData{TransitionClasses: classes}}
	}
	runStepCases(t, DataStoredInSeveralZones, []stepCase{
		{"no transitions", classes(), gemara.Passed, "three Availability Zones"},
		{"other classes", classes("GLACIER", "STANDARD_IA"), gemara.Passed, ""},
		{"One Zone-IA", classes("GLACIER", "ONEZONE_IA"), gemara.Failed, "One Zone-IA"},
		{"unreadable", d.Payload{}, gemara.NeedsReview, "could not read"},
	})

	rules := func(rules ...d.ReplicationRule) d.Payload {
		return d.Payload{Replication: &d.ReplicationData{Rules: rules}}
	}
	tracked := d.ReplicationRule{DestinationBucket: "arn:aws:s3:::copy", MetricsEnabled: true}
	untracked := d.ReplicationRule{DestinationBucket: "arn:aws:s3:::other"}
	runStepCases(t, ReplicationStatusReview, []stepCase{
		{"metrics on", rules(tracked), gemara.Passed, ""},
		{"metrics off for one rule", rules(tracked, untracked), gemara.NeedsReview, "arn:aws:s3:::other"},
		{"no rules", rules(), gemara.NeedsReview, "No replication rule"},
		{"unreadable", d.Payload{}, gemara.NeedsReview, "could not read"},
	})
	runStepCases(t, ReplicationDestinationsReview, []stepCase{
		{"two rules", rules(tracked, untracked, tracked), gemara.NeedsReview, "to arn:aws:s3:::copy, arn:aws:s3:::other."},
		{"no rules", rules(), gemara.NeedsReview, "No replication rule"},
		{"unreadable", d.Payload{}, gemara.NeedsReview, "could not read"},
	})

	lock := func(enabled bool, retention *d.RetentionData) d.Payload {
		return d.Payload{ObjectLock: &d.ObjectLockData{Enabled: &enabled, DefaultRetention: retention}}
	}
	compliance := lock(true, &d.RetentionData{Mode: ptr("COMPLIANCE"), Days: ptr(int32(30))})
	runStepCases(t, BackupImmutabilityReview, []stepCase{
		{"no lock", lock(false, nil), gemara.NeedsReview, "no Object Lock"},
		{"no default retention", lock(true, nil), gemara.NeedsReview, "no default retention"},
		{"default retention", compliance, gemara.NeedsReview, "30 day(s) in COMPLIANCE mode"},
	})
	runStepCases(t, RetentionLockPeriodReview, []stepCase{
		{"no lock", lock(false, nil), gemara.NotApplicable, ""},
		{"default retention", compliance, gemara.NeedsReview, "30 day(s) in COMPLIANCE mode"},
		{"years", lock(true, &d.RetentionData{Mode: ptr("GOVERNANCE"), Years: ptr(int32(7))}), gemara.NeedsReview, "7 year(s) in GOVERNANCE mode"},
		{"no period", lock(true, &d.RetentionData{Mode: ptr("GOVERNANCE")}), gemara.NeedsReview, "an unknown period"},
		{"unreadable", d.Payload{}, gemara.NeedsReview, "no Object Lock that the plugin can see"},
	})
}

func TestStorageSettingSteps(t *testing.T) {
	lifecycle := func(rules d.LifecycleData, versioning *string) d.Payload {
		return d.Payload{Lifecycle: &rules, Versioning: &d.VersioningData{Status: versioning}}
	}
	moves := lifecycle(d.LifecycleData{TransitionClasses: []string{"GLACIER", "STANDARD_IA"}}, nil)
	runStepCases(t, TransitionClassesReview, []stepCase{
		{"none", lifecycle(d.LifecycleData{}, nil), gemara.NotApplicable, ""},
		{"some", moves, gemara.NeedsReview, "GLACIER, STANDARD_IA"},
		{"unreadable", d.Payload{}, gemara.NeedsReview, "could not read"},
	})
	runStepCases(t, ClassTransitionsLogged, []stepCase{
		{"no transitions", lifecycle(d.LifecycleData{}, nil), gemara.NeedsReview, "CCC.Core.CN04.AR02"},
		{"transitions", moves, gemara.NeedsReview, "CloudTrail leaves out"},
	})
	runStepCases(t, NoncurrentVersionsExpire, []stepCase{
		{"expire", lifecycle(d.LifecycleData{NoncurrentExpiryDays: 30}, ptr("Enabled")), gemara.Passed, "30 day(s)"},
		{"some expire", lifecycle(d.LifecycleData{OtherNoncurrentExpiryRules: 2}, ptr("Enabled")), gemara.NeedsReview, "2 lifecycle rule(s)"},
		{"never expire", lifecycle(d.LifecycleData{}, ptr("Enabled")), gemara.Failed, ""},
		{"versioning suspended", lifecycle(d.LifecycleData{}, ptr("Suspended")), gemara.Failed, ""},
		{"never versioned", lifecycle(d.LifecycleData{}, nil), gemara.NotApplicable, ""},
		{"unreadable", d.Payload{}, gemara.NeedsReview, "could not read"},
	})

	origins := func(origins ...string) d.Payload {
		return d.Payload{CORS: &d.CORSData{AllowedOrigins: origins}}
	}
	runStepCases(t, CorsWildcardOriginAbsent, []stepCase{
		{"no rules", origins(), gemara.NotApplicable, ""},
		{"every origin", origins("https://a.example", "*"), gemara.Failed, "(*)"},
		{"every https origin", origins("https://*"), gemara.Failed, "(https://*)"},
		{"every http origin", origins("http://*"), gemara.Failed, "(http://*)"},
		{"every scheme and host", origins("http*"), gemara.Failed, "(http*)"},
		{"every host, in upper case", origins("HTTPS:*"), gemara.Failed, "(HTTPS:*)"},
		{"every host on one port", origins("https://*:8443"), gemara.Failed, "(https://*:8443)"},
		{"every origin after a wildcard host", origins("*example.com", "*"), gemara.Failed, "(*)"},
		{"subdomains", origins("https://a.example", "https://*.example.com"), gemara.NeedsReview, "a wildcard: https://*.example.com."},
		{"any host that ends in a name", origins("*example.com"), gemara.NeedsReview, "*example.com"},
		{"any port", origins("https://a.example:*"), gemara.NeedsReview, "https://a.example:*"},
		{"no wildcard", origins("https://a.example", "http://b.example"), gemara.Passed, "https://a.example, http://b.example"},
		{"unreadable", d.Payload{}, gemara.NeedsReview, "could not read"},
	})
	runStepCases(t, CorsOriginsReview, []stepCase{
		{"no rules", origins(), gemara.NotApplicable, ""},
		{"every origin", origins("*"), gemara.Failed, ""},
		{"subdomains", origins("https://*.example.com"), gemara.NeedsReview, "https://*.example.com"},
		{"one origin", origins("https://a.example"), gemara.NeedsReview, "https://a.example"},
	})

	block := func(on bool) d.Payload {
		return d.Payload{PublicAccessBlock: &d.PublicAccessBlockData{BlockPublicAcls: &on, BlockPublicPolicy: &on, IgnorePublicAcls: &on, RestrictPublicBuckets: &on}}
	}
	oneOff := block(true)
	oneOff.PublicAccessBlock.RestrictPublicBuckets = ptr(false)
	runStepCases(t, PublicAccessBlocked, []stepCase{
		{"on", block(true), gemara.Passed, "refuses policies and ACLs"},
		{"off", block(false), gemara.NeedsReview, "does not turn on BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets. The account's block may"},
		{"one setting off", oneOff, gemara.NeedsReview, "does not turn on RestrictPublicBuckets. The account's block may"},
		{"not configured", d.Payload{PublicAccessBlock: &d.PublicAccessBlockData{NotConfigured: true}}, gemara.NeedsReview, "The account's block may cover it"},
		{"unreadable", d.Payload{}, gemara.NeedsReview, "could not read"},
	})
	runStepCases(t, PresignedUrlSingleMethod, []stepCase{{"any bucket", d.Payload{}, gemara.Passed, ""}})
}

// TestManualSteps covers the steps that never pass or fail, whatever the data.
func TestManualSteps(t *testing.T) {
	for name, step := range map[string]gemara.AssessmentStep{
		"AWS runs the S3 endpoints":     IanaPortAssignmentsReview,
		"client certificates":           MutualTlsReview,
		"MFA for the AWS console":       MfaForConsoleReview,
		"aws:PrincipalOrgID":            CrossTenantAccessReview,
		"answers requests":              ExistenceHiddenReview,
		"aws:SourceVpce":                RequestOriginReview,
		"GuardDuty":                     EnumerationAlertsReview,
		"service control policy":        LogSettingChangeReview,
		"EventBridge":                   ChangeAlertsReview,
		"are in eu-west-1":              LocationReview,
		"AWS Backup":                    RecentBackupReview,
		"s3:signatureAge":               PresignedUrlExpiryReview,
		"presigned POST":                PresignedUrlScopeReview,
		"signed on the client":          PresignedUrlGenerationLogged,
		"REST-QUERY-STRING":             PresignedUrlGenerationRestricted,
		"s3:PutBucketPublicAccessBlock": PublicAccessBlockChangeReview,
		"AWS Organizations":             PublicAccessBlockGuardrailReview,
		"s3:x-amz-storage-class":        ManualClassChangeReview,
		"aws:ResourceOrgID":             BucketOwnerReview,
	} {
		runStepCases(t, step, []stepCase{{name, d.Payload{Region: "eu-west-1"}, gemara.NeedsReview, name}})
	}
}
