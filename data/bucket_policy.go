package data

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// BucketPolicyData contains analyzed bucket policy information. A bucket without
// a policy has the zero value with IsPublic set to false.
type BucketPolicyData struct {
	// True when the policy denies every request sent over plain HTTP
	HasSSLOnlyPolicy bool
	// True when the policy denies every request sent with TLS 1.2 or earlier
	RequiresTLS13        bool
	HasKMSKeyRestriction bool
	// True when a statement allows requests by anyone, even if it has
	// conditions, unless they name the caller. S3 does not consider the policy
	// public if they limit the requests to fixed values, such as an IP range,
	// but the requests from there still need no credentials.
	AllowsEveryone bool
	// Whether S3 considers the policy public. Nil when S3 did not say.
	IsPublic   *bool
	PolicyJSON string
}

// oneOrMany reads a policy element that is either a single value or a list.
type oneOrMany[T any] []T

func (m *oneOrMany[T]) UnmarshalJSON(raw []byte) error {
	if strings.HasPrefix(strings.TrimSpace(string(raw)), "[") {
		return json.Unmarshal(raw, (*[]T)(m))
	}
	var single T
	if err := json.Unmarshal(raw, &single); err != nil {
		return err
	}
	*m = []T{single}
	return nil
}

// bucketPolicyStatement represents a single statement in an S3 bucket policy.
// NotAction and NotResource are left out. A statement that uses them has an
// empty Action or Resource, so it covers nothing here.
type bucketPolicyStatement struct {
	Effect       string
	Principal    json.RawMessage
	NotPrincipal json.RawMessage
	Action       oneOrMany[string]
	Resource     oneOrMany[string]
	// operator, then condition key, then values
	Condition map[string]map[string]oneOrMany[any]
}

// bucketPolicyDocument represents an S3 bucket policy document.
type bucketPolicyDocument struct {
	Statement oneOrMany[bucketPolicyStatement]
}

func fetchBucketPolicy(ctx context.Context, client S3Client, bucketName string) *BucketPolicyData {
	resp, err := client.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{
		Bucket: &bucketName,
	})
	if isNotConfigured(err, "NoSuchBucketPolicy") {
		public := false
		return &BucketPolicyData{IsPublic: &public}
	}
	if err != nil || resp.Policy == nil {
		return nil
	}

	var doc bucketPolicyDocument
	if err := json.Unmarshal([]byte(*resp.Policy), &doc); err != nil {
		return nil
	}

	bp := &BucketPolicyData{
		PolicyJSON:       *resp.Policy,
		HasSSLOnlyPolicy: doc.deniesEveryRequest(bucketName, isPlainHTTP),
		RequiresTLS13:    doc.deniesEveryRequest(bucketName, isBelowTLS13),
		// An Allow with NotPrincipal names everyone but a few.
		AllowsEveryone: slices.ContainsFunc(doc.Statement, func(stmt bucketPolicyStatement) bool {
			return stmt.Effect == "Allow" && (stmt.forEveryone() || stmt.NotPrincipal != nil) && !stmt.namesCaller()
		}),
	}
	for _, stmt := range doc.Statement {
		if stmt.Effect != "Deny" {
			continue
		}
		for _, keys := range stmt.Condition {
			for key := range keys {
				if strings.EqualFold(key, "s3:x-amz-server-side-encryption-aws-kms-key-id") {
					bp.HasKMSKeyRestriction = true
				}
			}
		}
	}

	status, err := client.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{
		Bucket: &bucketName,
	})
	if err == nil && status.PolicyStatus != nil {
		bp.IsPublic = status.PolicyStatus.IsPublic
	}
	return bp
}

// deniesEveryRequest reports whether the policy denies every request, by anyone,
// that meets a condition. The bucket and its objects are separate resources, so
// one statement can cover the bucket and another one its objects.
func (doc bucketPolicyDocument) deniesEveryRequest(bucketName string, condition func(operator, key string, values []any) bool) bool {
	bucketARN := "arn:aws:s3:::" + bucketName
	denied := func(covers func(resource string) bool) bool {
		return slices.ContainsFunc(doc.Statement, func(stmt bucketPolicyStatement) bool {
			return stmt.Effect == "Deny" && stmt.forEveryone() && stmt.forEveryAction() &&
				slices.ContainsFunc(stmt.Resource, covers) && stmt.hasOnlyCondition(condition)
		})
	}
	return denied(func(resource string) bool { return matchesARN(resource, bucketARN) }) &&
		denied(func(resource string) bool {
			// Ending in * and matching the empty key means matching any key.
			return strings.HasSuffix(resource, "*") && matchesARN(resource, bucketARN+"/")
		})
}

// forEveryone reports whether the principal is "*" or {"AWS": "*"}.
func (stmt bucketPolicyStatement) forEveryone() bool {
	var all string
	if json.Unmarshal(stmt.Principal, &all) == nil {
		return all == "*"
	}
	var byType map[string]oneOrMany[string]
	if json.Unmarshal(stmt.Principal, &byType) != nil {
		return false
	}
	return slices.Contains(byType["AWS"], "*")
}

// callerOperators are the condition operators that do not match a request
// without the key. Negated ones such as StringNotEquals, and those that end in
// IfExists, do match it.
var callerOperators = []string{"StringEquals", "StringEqualsIgnoreCase", "StringLike", "ArnEquals", "ArnLike"}

var accountID = regexp.MustCompile(`^[0-9]{12}$`)

// namesCaller reports whether a condition limits the statement to callers from
// an organization or account, or with some ARN. Such callers need credentials.
func (stmt bucketPolicyStatement) namesCaller() bool {
	for operator, keys := range stmt.Condition {
		if !slices.Contains(callerOperators, strings.TrimPrefix(operator, "ForAnyValue:")) {
			continue
		}
		for key, values := range keys {
			switch strings.ToLower(key) {
			case "aws:principalorgid", "aws:principalorgpaths", "aws:principalarn":
				return true
			case "aws:principalaccount":
				// It is "anonymous" for a request without credentials, which a
				// wildcard matches too.
				if !slices.ContainsFunc(values, func(value any) bool { return !accountID.MatchString(fmt.Sprint(value)) }) {
					return true
				}
			}
		}
	}
	return false
}

func (stmt bucketPolicyStatement) forEveryAction() bool {
	return slices.ContainsFunc(stmt.Action, func(action string) bool {
		return action == "*" || strings.EqualFold(action, "s3:*")
	})
}

// hasOnlyCondition reports whether the statement has the condition and no other
// one, which would limit the statement to some of the requests.
func (stmt bucketPolicyStatement) hasOnlyCondition(condition func(operator, key string, values []any) bool) bool {
	if len(stmt.Condition) != 1 {
		return false
	}
	for operator, keys := range stmt.Condition {
		if len(keys) != 1 {
			return false
		}
		for key, values := range keys {
			return condition(operator, key, values)
		}
	}
	return false
}

// isPlainHTTP matches {"Bool": {"aws:SecureTransport": "false"}}.
func isPlainHTTP(operator, key string, values []any) bool {
	return (operator == "Bool" || operator == "BoolIfExists") &&
		strings.EqualFold(key, "aws:SecureTransport") &&
		slices.ContainsFunc(values, func(value any) bool {
			return strings.EqualFold(fmt.Sprint(value), "false")
		})
}

// isBelowTLS13 matches {"NumericLessThan": {"s3:TlsVersion": "1.3"}}.
func isBelowTLS13(operator, key string, values []any) bool {
	return (operator == "NumericLessThan" || operator == "NumericLessThanIfExists") &&
		strings.EqualFold(key, "s3:TlsVersion") &&
		slices.ContainsFunc(values, func(value any) bool {
			version, err := strconv.ParseFloat(fmt.Sprint(value), 64)
			return err == nil && version >= 1.3
		})
}

// partition matches the partition of an ARN, such as aws or aws-us-gov. A bucket
// policy can only name its own.
var partition = regexp.MustCompile(`^arn:aws[a-z-]*:`)

// matchesARN matches an ARN in the aws partition with a policy's Resource, in
// which * stands for any characters and ? for one.
func matchesARN(resource, arn string) bool {
	pattern := regexp.QuoteMeta(partition.ReplaceAllString(resource, "arn:aws:"))
	pattern = strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(pattern)
	matched, err := regexp.MatchString("^(?s:"+pattern+")$", arn)
	return err == nil && matched
}
