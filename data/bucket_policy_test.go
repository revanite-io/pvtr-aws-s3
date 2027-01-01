package data

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

func TestFetchBucketPolicyConditions(t *testing.T) {
	const (
		bucket   = `"arn:aws:s3:::my-bucket"`
		objects  = `"arn:aws:s3:::my-bucket/*"`
		both     = `[` + bucket + `,` + objects + `]`
		http     = `{"Bool":{"aws:SecureTransport":"false"}}`
		everyone = `"*"`
	)
	// statement builds a statement. An element given as "" is left out.
	statement := func(effect, principal, action, resource, condition string) string {
		s := `{"Effect":"` + effect + `"`
		for name, value := range map[string]string{"Principal": principal, "Action": action, "Resource": resource, "Condition": condition} {
			if value != "" {
				s += `,"` + name + `":` + value
			}
		}
		return s + `}`
	}
	deny := func(resource, condition string) string {
		return statement("Deny", everyone, `"s3:*"`, resource, condition)
	}

	tests := []struct {
		name           string
		statements     string // the value of Statement
		wantSSL, wantT bool
	}{
		{"both resources", `[` + deny(both, http) + `]`, true, false},
		{"a single statement", deny(both, http), true, false},
		{"one statement each", `[` + deny(bucket, http) + `,` + deny(objects, http) + `]`, true, false},
		{"one wildcard for both", deny(`"arn:aws:s3:::my-bucket*"`, http), true, false},
		{"every resource", deny(`"*"`, http), true, false},
		{"another partition", deny(`["arn:aws-us-gov:s3:::my-bucket","arn:aws-us-gov:s3:::my-bucket/*"]`, http), true, false},
		{"objects only", deny(objects, http), false, false},
		{"bucket only", deny(bucket, http), false, false},
		{"one key prefix", deny(`[`+bucket+`,"arn:aws:s3:::my-bucket/public/*"]`, http), false, false},
		{"one object", deny(`[`+bucket+`,"arn:aws:s3:::my-bucket/a"]`, http), false, false},
		{"another bucket", deny(`["arn:aws:s3:::other","arn:aws:s3:::other/*"]`, http), false, false},
		{"no resource", deny("", http), false, false},

		{"AWS principal", statement("Deny", `{"AWS":"*"}`, `"s3:*"`, both, http), true, false},
		{"AWS principal list", statement("Deny", `{"AWS":["*"]}`, `"s3:*"`, both, http), true, false},
		{"one account", statement("Deny", `{"AWS":"arn:aws:iam::123456789012:root"}`, `"s3:*"`, both, http), false, false},
		{"a service", statement("Deny", `{"Service":"*"}`, `"s3:*"`, both, http), false, false},
		{"no principal", statement("Deny", "", `"s3:*"`, both, http), false, false},

		{"every action", statement("Deny", everyone, `"*"`, both, http), true, false},
		{"action list", statement("Deny", everyone, `["s3:GetObject","S3:*"]`, both, http), true, false},
		{"some actions", statement("Deny", everyone, `["s3:GetObject","s3:PutObject"]`, both, http), false, false},
		{"no action", statement("Deny", everyone, "", both, http), false, false},

		{"allow over TLS", statement("Allow", everyone, `"s3:*"`, both, `{"Bool":{"aws:SecureTransport":"true"}}`), false, false},
		{"allow over HTTP", statement("Allow", everyone, `"s3:*"`, both, http), false, false},
		{"boolean value", deny(both, `{"Bool":{"aws:SecureTransport":false}}`), true, false},
		{"value list, key in lower case", deny(both, `{"BoolIfExists":{"aws:securetransport":["false"]}}`), true, false},
		{"deny over TLS", deny(both, `{"Bool":{"aws:SecureTransport":"true"}}`), false, false},
		{"another operator", deny(both, `{"Null":{"aws:SecureTransport":"false"}}`), false, false},
		{"a second key", deny(both, `{"Bool":{"aws:SecureTransport":"false","aws:ViaAWSService":"false"}}`), false, false},
		{"a second operator", deny(both, `{"Bool":{"aws:SecureTransport":"false"},"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}`), false, false},
		{"no condition", deny(both, ""), false, false},

		{"below TLS 1.3", deny(both, `{"NumericLessThan":{"s3:TlsVersion":"1.3"}}`), false, true},
		{"below TLS 1.3 as a number", deny(both, `{"NumericLessThanIfExists":{"s3:TlsVersion":1.3}}`), false, true},
		{"below TLS 1.2", deny(both, `{"NumericLessThan":{"s3:TlsVersion":"1.2"}}`), false, false},
		{"not a number", deny(both, `{"NumericLessThan":{"s3:TlsVersion":"x"}}`), false, false},
		{"HTTP and TLS 1.2", `[` + deny(both, http) + `,` + deny(both, `{"NumericLessThan":{"s3:TlsVersion":["1.3"]}}`) + `]`, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := `{"Version":"2012-10-17","Statement":` + tt.statements + `}`
			got := fetchBucketPolicy(context.Background(), &mockS3Client{policyResp: &s3.GetBucketPolicyOutput{Policy: &policy}}, "my-bucket")
			if got == nil {
				t.Fatalf("policy not read: %s", policy)
			}
			if got.HasSSLOnlyPolicy != tt.wantSSL || got.RequiresTLS13 != tt.wantT {
				t.Errorf("got HasSSLOnlyPolicy %v and RequiresTLS13 %v, want %v and %v", got.HasSSLOnlyPolicy, got.RequiresTLS13, tt.wantSSL, tt.wantT)
			}
		})
	}
}

func TestFetchBucketPolicyAllowsEveryone(t *testing.T) {
	for statement, want := range map[string]bool{
		`{"Effect":"Allow","Principal":"*","Condition":{"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}}`:      true,
		`{"Effect":"Allow","Principal":{"AWS":"*"},"Condition":{"StringEquals":{"aws:SourceVpc":"vpc-1"}}}`: true,
		`{"Effect":"Allow","Principal":{"AWS":["123456789012","*"]}}`:                                       true,
		`{"Effect":"Allow","NotPrincipal":{"AWS":"123456789012"}}`:                                          true,
		`{"Effect":"Allow","Principal":{"AWS":"123456789012"}}`:                                             false,
		`{"Effect":"Allow","Principal":{"Service":"logging.s3.amazonaws.com"}}`:                             false,
		`{"Effect":"Deny","Principal":"*"}`:                                                                 false,
		`{"Effect":"Deny","NotPrincipal":{"AWS":"123456789012"}}`:                                           false,

		// Conditions that name the caller, and ones that also match a request
		// without credentials.
		`{"Effect":"Allow","Principal":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}}`:                                                     false,
		`{"Effect":"Allow","Principal":"*","Condition":{"StringEquals":{"AWS:principalorgid":["o-1","o-2"]},"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}}`: false,
		`{"Effect":"Allow","Principal":"*","Condition":{"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-1/*"}}}`:                                      false,
		`{"Effect":"Allow","Principal":"*","Condition":{"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::123456789012:role/*"}}}`:                               false,
		`{"Effect":"Allow","Principal":"*","Condition":{"StringEquals":{"aws:PrincipalAccount":["123456789012","210987654321"]}}}`:                         false,
		`{"Effect":"Allow","Principal":"*","Condition":{"StringLike":{"aws:PrincipalAccount":"*"}}}`:                                                       true,
		`{"Effect":"Allow","Principal":"*","Condition":{"StringEquals":{"aws:PrincipalAccount":["123456789012","anonymous"]}}}`:                            true,
		`{"Effect":"Allow","Principal":"*","Condition":{"StringNotEquals":{"aws:PrincipalOrgID":"o-1"}}}`:                                                  true,
		`{"Effect":"Allow","Principal":"*","Condition":{"StringEqualsIfExists":{"aws:PrincipalOrgID":"o-1"}}}`:                                             true,
		`{"Effect":"Allow","Principal":"*","Condition":{"ForAllValues:StringLike":{"aws:PrincipalOrgPaths":"o-1/*"}}}`:                                     true,
		`{"Effect":"Allow","Principal":"*","Condition":{"Null":{"aws:PrincipalArn":"true"}}}`:                                                              true,
		`{"Effect":"Allow","NotPrincipal":{"AWS":"123456789012"},"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}}`:                               false,
	} {
		policy := `{"Statement":[{"Effect":"Deny","Principal":"*"},` + statement + `]}`
		got := fetchBucketPolicy(context.Background(), &mockS3Client{policyResp: &s3.GetBucketPolicyOutput{Policy: &policy}}, "my-bucket")
		if got == nil || got.AllowsEveryone != want {
			t.Errorf("%s: got %+v, want AllowsEveryone %v", statement, got, want)
		}
	}
}

func TestFetchBucketPolicyStatus(t *testing.T) {
	policy := `{"Statement":[]}`
	withStatus := func(status *s3.GetBucketPolicyStatusOutput, err error) *mockS3Client {
		return &mockS3Client{policyResp: &s3.GetBucketPolicyOutput{Policy: &policy}, policyStatusResp: status, policyStatusErr: err}
	}
	public := func(public bool) *s3.GetBucketPolicyStatusOutput {
		return &s3.GetBucketPolicyStatusOutput{PolicyStatus: &s3types.PolicyStatus{IsPublic: &public}}
	}
	broken := "{"
	tests := []struct {
		name       string
		client     *mockS3Client
		wantPolicy bool
		wantPublic *bool
	}{
		{"public", withStatus(public(true), nil), true, ptr(true)},
		{"not public", withStatus(public(false), nil), true, ptr(false)},
		{"status unreadable", withStatus(nil, errors.New("access denied")), true, nil},
		{"no policy", &mockS3Client{policyErr: notConfigured("NoSuchBucketPolicy")}, true, ptr(false)},
		{"policy unreadable", &mockS3Client{policyErr: notConfigured("AccessDenied")}, false, nil},
		{"malformed policy", &mockS3Client{policyResp: &s3.GetBucketPolicyOutput{Policy: &broken}}, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := fetchBucketPolicy(context.Background(), tt.client, "my-bucket")
			if (got != nil) != tt.wantPolicy {
				t.Fatalf("got policy data %v, want any: %v", got, tt.wantPolicy)
			}
			if got == nil {
				return
			}
			if (got.IsPublic == nil) != (tt.wantPublic == nil) || got.IsPublic != nil && *got.IsPublic != *tt.wantPublic {
				t.Errorf("IsPublic: got %v, want %v", got.IsPublic, tt.wantPublic)
			}
		})
	}
}
