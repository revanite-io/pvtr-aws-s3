package data

import (
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cloudtrailtypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/privateerproj/privateer-sdk/config"
)

func testConfig(bucketName string) *config.Config {
	return &config.Config{
		Vars: map[string]interface{}{
			"bucketname": bucketName,
		},
	}
}

// --- LoadWithOptions ---

func TestLoadWithOptions_MissingBucketName(t *testing.T) {
	cfg := &config.Config{Vars: map[string]interface{}{}}
	_, err := LoadWithOptions(cfg, allMockOptions()...)
	if err == nil {
		t.Fatal("expected error for missing bucketname")
	}
}

func TestLoadWithOptions_MinimalSuccess(t *testing.T) {
	result, err := LoadWithOptions(testConfig("my-bucket"), allMockOptions()...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	payload, ok := result.(Payload)
	if !ok {
		t.Fatalf("expected Payload, got %T", result)
	}

	if payload.BucketName != "my-bucket" {
		t.Errorf("BucketName = %q, want %q", payload.BucketName, "my-bucket")
	}

	if payload.Region != "us-east-2" {
		t.Errorf("Region = %q, want %q", payload.Region, "us-east-2")
	}
}

func TestLoadWithOptions_LocationError(t *testing.T) {
	opts := []Option{
		WithS3Client(&mockS3Client{
			locationErr: errors.New("access denied"),
		}),
		WithCloudTrailClient(&mockCloudTrailClient{}),
	}
	_, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err == nil {
		t.Fatal("expected error when location fetch fails")
	}
}

func TestLoadWithOptions_Region(t *testing.T) {
	for location, want := range map[s3types.BucketLocationConstraint]string{
		"":          "us-east-1",
		"EU":        "eu-west-1",
		"eu-west-3": "eu-west-3",
	} {
		opts := []Option{
			WithS3Client(&mockS3Client{locationResp: &s3.GetBucketLocationOutput{LocationConstraint: location}}),
			WithCloudTrailClient(&mockCloudTrailClient{}),
		}
		result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := result.(Payload).Region; got != want {
			t.Errorf("location %q: Region = %q, want %q", location, got, want)
		}
	}
}

// --- fetchVersioning ---

func TestLoadWithOptions_Versioning(t *testing.T) {
	opts := []Option{
		WithS3Client(&mockS3Client{
			versioningResp: &s3.GetBucketVersioningOutput{
				Status:    s3types.BucketVersioningStatusEnabled,
				MFADelete: s3types.MFADeleteStatusEnabled,
			},
		}),
		WithCloudTrailClient(&mockCloudTrailClient{}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Versioning == nil {
		t.Fatal("Versioning is nil")
	}
	if payload.Versioning.Status == nil || *payload.Versioning.Status != "Enabled" {
		t.Errorf("Status = %v, want Enabled", payload.Versioning.Status)
	}
	if payload.Versioning.MFADelete == nil || *payload.Versioning.MFADelete != "Enabled" {
		t.Errorf("MFADelete = %v, want Enabled", payload.Versioning.MFADelete)
	}
}

func TestLoadWithOptions_VersioningError(t *testing.T) {
	opts := []Option{
		WithS3Client(&mockS3Client{
			versioningErr: errors.New("fail"),
		}),
		WithCloudTrailClient(&mockCloudTrailClient{}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)
	if payload.Versioning != nil {
		t.Error("expected nil Versioning on error")
	}
}

// --- fetchEncryption ---

func TestLoadWithOptions_Encryption(t *testing.T) {
	kmsKeyID := "arn:aws:kms:us-east-1:123456789012:key/test-key"
	bke := true
	opts := []Option{
		WithS3Client(&mockS3Client{
			encryptionResp: &s3.GetBucketEncryptionOutput{
				ServerSideEncryptionConfiguration: &s3types.ServerSideEncryptionConfiguration{
					Rules: []s3types.ServerSideEncryptionRule{
						{
							ApplyServerSideEncryptionByDefault: &s3types.ServerSideEncryptionByDefault{
								SSEAlgorithm:   s3types.ServerSideEncryptionAwsKms,
								KMSMasterKeyID: &kmsKeyID,
							},
							BucketKeyEnabled: &bke,
						},
					},
				},
			},
		}),
		WithCloudTrailClient(&mockCloudTrailClient{}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Encryption == nil {
		t.Fatal("Encryption is nil")
	}
	if payload.Encryption.SSEAlgorithm == nil || *payload.Encryption.SSEAlgorithm != "aws:kms" {
		t.Errorf("SSEAlgorithm = %v, want aws:kms", payload.Encryption.SSEAlgorithm)
	}
	if payload.Encryption.KMSMasterKeyID == nil || *payload.Encryption.KMSMasterKeyID != kmsKeyID {
		t.Errorf("KMSMasterKeyID = %v, want %s", payload.Encryption.KMSMasterKeyID, kmsKeyID)
	}
	if payload.Encryption.BucketKeyEnabled == nil || !*payload.Encryption.BucketKeyEnabled {
		t.Error("BucketKeyEnabled should be true")
	}
}

func TestLoadWithOptions_EncryptionNoRules(t *testing.T) {
	opts := []Option{
		WithS3Client(&mockS3Client{
			encryptionResp: &s3.GetBucketEncryptionOutput{
				ServerSideEncryptionConfiguration: &s3types.ServerSideEncryptionConfiguration{
					Rules: []s3types.ServerSideEncryptionRule{},
				},
			},
		}),
		WithCloudTrailClient(&mockCloudTrailClient{}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)
	if payload.Encryption != nil {
		t.Error("expected nil Encryption when no rules")
	}
}

// --- fetchObjectLock ---

func TestLoadWithOptions_ObjectLock(t *testing.T) {
	days := ptr(int32(1))
	opts := []Option{
		WithS3Client(&mockS3Client{
			objectLockResp: &s3.GetObjectLockConfigurationOutput{
				ObjectLockConfiguration: &s3types.ObjectLockConfiguration{
					ObjectLockEnabled: s3types.ObjectLockEnabledEnabled,
					Rule: &s3types.ObjectLockRule{
						DefaultRetention: &s3types.DefaultRetention{
							Mode: s3types.ObjectLockRetentionModeCompliance,
							Days: days,
						},
					},
				},
			},
		}),
		WithCloudTrailClient(&mockCloudTrailClient{}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.ObjectLock == nil {
		t.Fatal("ObjectLock is nil")
	}
	if payload.ObjectLock.Enabled == nil || !*payload.ObjectLock.Enabled {
		t.Error("ObjectLock.Enabled should be true")
	}
	if payload.ObjectLock.DefaultRetention == nil {
		t.Fatal("DefaultRetention is nil")
	}
	if payload.ObjectLock.DefaultRetention.Mode == nil || *payload.ObjectLock.DefaultRetention.Mode != "COMPLIANCE" {
		t.Errorf("Mode = %v, want COMPLIANCE", payload.ObjectLock.DefaultRetention.Mode)
	}
	if payload.ObjectLock.DefaultRetention.Days == nil || *payload.ObjectLock.DefaultRetention.Days != 1 {
		t.Errorf("Days = %v, want 1", payload.ObjectLock.DefaultRetention.Days)
	}
}

// --- fetchPublicAccessBlock ---

func TestLoadWithOptions_PublicAccessBlock(t *testing.T) {
	opts := []Option{
		WithS3Client(&mockS3Client{
			publicAccessResp: &s3.GetPublicAccessBlockOutput{
				PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{
					BlockPublicAcls:       ptr(true),
					BlockPublicPolicy:     ptr(true),
					IgnorePublicAcls:      ptr(true),
					RestrictPublicBuckets: ptr(true),
				},
			},
		}),
		WithCloudTrailClient(&mockCloudTrailClient{}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.PublicAccessBlock == nil {
		t.Fatal("PublicAccessBlock is nil")
	}
	if payload.PublicAccessBlock.BlockPublicAcls == nil || !*payload.PublicAccessBlock.BlockPublicAcls {
		t.Error("BlockPublicAcls should be true")
	}
	if payload.PublicAccessBlock.RestrictPublicBuckets == nil || !*payload.PublicAccessBlock.RestrictPublicBuckets {
		t.Error("RestrictPublicBuckets should be true")
	}
}

// --- fetchLogging ---

func TestLoadWithOptions_Logging(t *testing.T) {
	logBucket := "my-log-bucket"
	prefix := "access-logs/"
	opts := []Option{
		WithS3Client(&mockS3Client{
			loggingResp: &s3.GetBucketLoggingOutput{
				LoggingEnabled: &s3types.LoggingEnabled{
					TargetBucket: &logBucket,
					TargetPrefix: &prefix,
				},
			},
			taggingResp: &s3.GetBucketTaggingOutput{
				TagSet: []s3types.Tag{
					{Key: ptr("sensitivity"), Value: ptr("high")},
					{Key: ptr("purpose"), Value: ptr("access-logs")},
				},
			},
		}),
		WithCloudTrailClient(&mockCloudTrailClient{}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Logging == nil {
		t.Fatal("Logging is nil")
	}
	if !payload.Logging.Enabled {
		t.Error("Logging.Enabled should be true")
	}
	if payload.Logging.TargetBucket == nil || *payload.Logging.TargetBucket != logBucket {
		t.Errorf("TargetBucket = %v, want %s", payload.Logging.TargetBucket, logBucket)
	}
	if payload.Logging.LogBucketTags == nil {
		t.Fatal("LogBucketTags is nil")
	}
	if payload.Logging.LogBucketTags["sensitivity"] != "high" {
		t.Errorf("sensitivity tag = %q, want %q", payload.Logging.LogBucketTags["sensitivity"], "high")
	}
}

func TestLoadWithOptions_LoggingDisabled(t *testing.T) {
	result, err := LoadWithOptions(testConfig("my-bucket"), allMockOptions()...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.Logging == nil {
		t.Fatal("Logging is nil")
	}
	if payload.Logging.Enabled {
		t.Error("Logging.Enabled should be false when no logging configured")
	}
}

// --- fetchBucketPolicy ---

func TestLoadWithOptions_BucketPolicySSLAndKMS(t *testing.T) {
	policy := `{
		"Version": "2012-10-17",
		"Statement": [
			{
				"Sid": "DenyInsecureTransport",
				"Effect": "Deny",
				"Principal": "*",
				"Action": "s3:*",
				"Resource": ["arn:aws:s3:::my-bucket", "arn:aws:s3:::my-bucket/*"],
				"Condition": {
					"Bool": {"aws:SecureTransport": "false"}
				}
			},
			{
				"Sid": "DenyUntrustedKMSKey",
				"Effect": "Deny",
				"Principal": "*",
				"Action": "s3:PutObject",
				"Condition": {
					"StringNotEqualsIfExists": {
						"s3:x-amz-server-side-encryption-aws-kms-key-id": "arn:aws:kms:us-east-1:123:key/abc"
					}
				}
			}
		]
	}`
	opts := []Option{
		WithS3Client(&mockS3Client{
			policyResp: &s3.GetBucketPolicyOutput{Policy: &policy},
		}),
		WithCloudTrailClient(&mockCloudTrailClient{}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.BucketPolicy == nil {
		t.Fatal("BucketPolicy is nil")
	}
	if !payload.BucketPolicy.HasSSLOnlyPolicy {
		t.Error("HasSSLOnlyPolicy should be true")
	}
	if !payload.BucketPolicy.HasKMSKeyRestriction {
		t.Error("HasKMSKeyRestriction should be true")
	}
}

func TestLoadWithOptions_BucketPolicyAllowOnly(t *testing.T) {
	policy := `{
		"Version": "2012-10-17",
		"Statement": [
			{
				"Sid": "AllowAccess",
				"Effect": "Allow",
				"Principal": "*",
				"Action": "s3:GetObject"
			}
		]
	}`
	opts := []Option{
		WithS3Client(&mockS3Client{
			policyResp: &s3.GetBucketPolicyOutput{Policy: &policy},
		}),
		WithCloudTrailClient(&mockCloudTrailClient{}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.BucketPolicy == nil {
		t.Fatal("BucketPolicy is nil")
	}
	if payload.BucketPolicy.HasSSLOnlyPolicy {
		t.Error("HasSSLOnlyPolicy should be false for Allow-only policy")
	}
	if payload.BucketPolicy.HasKMSKeyRestriction {
		t.Error("HasKMSKeyRestriction should be false for Allow-only policy")
	}
}

// --- fetchCloudTrail ---

func TestLoadWithOptions_CloudTrailClassicSelector(t *testing.T) {
	trailARN := "arn:aws:cloudtrail:us-east-2:123456789012:trail/my-trail"
	s3Type := "AWS::S3::Object"
	opts := []Option{
		WithS3Client(&mockS3Client{}),
		WithCloudTrailClient(&mockCloudTrailClient{
			describeResp: &cloudtrailOutput{
				TrailList: []cloudtrailtypes.Trail{
					{TrailARN: &trailARN, HomeRegion: ptr("us-east-2")},
				},
			},
			selectorsResp: &selectorsOutput{
				EventSelectors: []cloudtrailtypes.EventSelector{
					{
						DataResources: []cloudtrailtypes.DataResource{
							{
								Type:   &s3Type,
								Values: []string{fmt.Sprintf("arn:aws:s3:::%s/", "my-bucket")},
							},
						},
					},
				},
			},
		}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.CloudTrail == nil {
		t.Fatal("CloudTrail is nil")
	}
	if payload.CloudTrail.DeletionsTrail != trailARN {
		t.Errorf("DeletionsTrail = %q, want %s", payload.CloudTrail.DeletionsTrail, trailARN)
	}
}

func TestLoadWithOptions_CloudTrailNoTrails(t *testing.T) {
	result, err := LoadWithOptions(testConfig("my-bucket"), allMockOptions()...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.CloudTrail == nil {
		t.Fatal("CloudTrail is nil")
	}
	if payload.CloudTrail.DeletionsTrail != "" {
		t.Error("DeletionsTrail should be empty when no trails exist")
	}
}

func TestLoadWithOptions_CloudTrailAdvancedSelector(t *testing.T) {
	trailARN := "arn:aws:cloudtrail:us-east-2:123456789012:trail/advanced-trail"
	resourceTypeField := "resources.type"
	opts := []Option{
		WithS3Client(&mockS3Client{}),
		WithCloudTrailClient(&mockCloudTrailClient{
			describeResp: &cloudtrailOutput{
				TrailList: []cloudtrailtypes.Trail{
					{TrailARN: &trailARN, HomeRegion: ptr("us-east-2")},
				},
			},
			selectorsResp: &selectorsOutput{
				AdvancedEventSelectors: []cloudtrailtypes.AdvancedEventSelector{
					{
						FieldSelectors: []cloudtrailtypes.AdvancedFieldSelector{
							{
								Field:  &resourceTypeField,
								Equals: []string{"AWS::S3::Object"},
							},
						},
					},
				},
			},
		}),
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	payload := result.(Payload)

	if payload.CloudTrail == nil {
		t.Fatal("CloudTrail is nil")
	}
	if payload.CloudTrail.DeletionsTrail != trailARN {
		t.Error("DeletionsTrail should be set for advanced event selector matching S3")
	}
}

// Type aliases to keep test code concise
type cloudtrailOutput = cloudtrail.DescribeTrailsOutput
type selectorsOutput = cloudtrail.GetEventSelectorsOutput

// --- Object version sampling ---

func versionSamplingClient(list *s3.ListObjectVersionsOutput, listErr error) *mockS3Client {
	return &mockS3Client{
		versioningResp:   &s3.GetBucketVersioningOutput{Status: s3types.BucketVersioningStatusEnabled},
		listVersionsResp: list,
		listVersionsErr:  listErr,
	}
}

func TestLoadWithOptions_ObjectVersionSample(t *testing.T) {
	mock := versionSamplingClient(&s3.ListObjectVersionsOutput{
		Versions: []s3types.ObjectVersion{
			{Key: ptr("modified.txt"), IsLatest: ptr(true)},
			{Key: ptr("modified.txt"), IsLatest: ptr(false)},
			{Key: ptr("removed.txt"), IsLatest: ptr(false)},
			{Key: ptr("untouched.txt"), IsLatest: ptr(true)},
		},
		DeleteMarkers: []s3types.DeleteMarkerEntry{
			{Key: ptr("removed.txt"), IsLatest: ptr(true)},
		},
	}, nil)

	result, err := LoadWithOptions(testConfig("my-bucket"), WithS3Client(mock), WithCloudTrailClient(&mockCloudTrailClient{}))
	if err != nil {
		t.Fatal(err)
	}
	sample := result.(Payload).ObjectVersions
	if sample == nil {
		t.Fatal("ObjectVersions is nil")
	}
	if sample.SampledCount != 5 || sample.NoncurrentCount != 2 {
		t.Errorf("SampledCount=%d NoncurrentCount=%d, want 5 and 2", sample.SampledCount, sample.NoncurrentCount)
	}
	if sample.ModifiedWithHistory != 1 {
		t.Errorf("ModifiedWithHistory=%d, want 1", sample.ModifiedWithHistory)
	}
	if sample.DeleteMarkersRetained != 1 {
		t.Errorf("DeleteMarkersRetained=%d, want 1", sample.DeleteMarkersRetained)
	}
}

func TestLoadWithOptions_ObjectVersionsSkippedWhenVersioningDisabled(t *testing.T) {
	mock := &mockS3Client{
		versioningResp: &s3.GetBucketVersioningOutput{Status: s3types.BucketVersioningStatusSuspended},
	}
	result, err := LoadWithOptions(testConfig("my-bucket"), WithS3Client(mock), WithCloudTrailClient(&mockCloudTrailClient{}))
	if err != nil {
		t.Fatal(err)
	}
	if result.(Payload).ObjectVersions != nil {
		t.Error("ObjectVersions should be nil when versioning is not enabled")
	}
}

func TestLoadWithOptions_ObjectVersionListErrorLeavesNil(t *testing.T) {
	mock := versionSamplingClient(nil, errors.New("list failed"))
	result, err := LoadWithOptions(testConfig("my-bucket"), WithS3Client(mock), WithCloudTrailClient(&mockCloudTrailClient{}))
	if err != nil {
		t.Fatal(err)
	}
	if result.(Payload).ObjectVersions != nil {
		t.Error("ObjectVersions should be nil when listing fails")
	}
}

func TestLogsEventsDeletions(t *testing.T) {
	const bucket = "arn:aws:s3:::my-bucket/"
	field := func(name string, fs cloudtrailtypes.AdvancedFieldSelector) cloudtrailtypes.AdvancedFieldSelector {
		fs.Field = &name
		return fs
	}
	equals := func(name string, values ...string) cloudtrailtypes.AdvancedFieldSelector {
		return field(name, cloudtrailtypes.AdvancedFieldSelector{Equals: values})
	}
	// advanced returns a selector for S3 object events with further fields.
	advanced := func(fields ...cloudtrailtypes.AdvancedFieldSelector) cloudtrailtypes.AdvancedEventSelector {
		return cloudtrailtypes.AdvancedEventSelector{FieldSelectors: append([]cloudtrailtypes.AdvancedFieldSelector{
			equals("eventCategory", "Data"), equals("resources.type", "AWS::S3::Object"),
		}, fields...)}
	}
	arn := func(fs cloudtrailtypes.AdvancedFieldSelector) cloudtrailtypes.AdvancedEventSelector {
		return advanced(field("resources.ARN", fs))
	}
	classic := func(readWrite cloudtrailtypes.ReadWriteType, resourceType string, values ...string) selectorsOutput {
		return selectorsOutput{EventSelectors: []cloudtrailtypes.EventSelector{{
			ReadWriteType: readWrite,
			DataResources: []cloudtrailtypes.DataResource{{Type: &resourceType, Values: values}},
		}}}
	}
	trail := func(selectors ...cloudtrailtypes.AdvancedEventSelector) selectorsOutput {
		return selectorsOutput{AdvancedEventSelectors: selectors}
	}
	type fieldSelector = cloudtrailtypes.AdvancedFieldSelector

	tests := []struct {
		name      string
		selectors selectorsOutput
		want      bool
	}{
		{"no selectors", selectorsOutput{}, false},

		{"classic, this bucket", classic(cloudtrailtypes.ReadWriteTypeAll, "AWS::S3::Object", bucket), true},
		{"classic, all buckets", classic(cloudtrailtypes.ReadWriteTypeAll, "AWS::S3::Object", "arn:aws:s3"), true},
		{"classic, write only", classic(cloudtrailtypes.ReadWriteTypeWriteOnly, "AWS::S3::Object", bucket), true},
		{"classic, read only", classic(cloudtrailtypes.ReadWriteTypeReadOnly, "AWS::S3::Object", bucket), false},
		{"classic, another bucket", classic(cloudtrailtypes.ReadWriteTypeAll, "AWS::S3::Object", "arn:aws:s3:::other-bucket/"), false},
		{"classic, one key prefix", classic(cloudtrailtypes.ReadWriteTypeAll, "AWS::S3::Object", bucket+"logs/"), false},
		{"classic, another service", classic(cloudtrailtypes.ReadWriteTypeAll, "AWS::Lambda::Function", "arn:aws:lambda"), false},

		{"all buckets", trail(advanced()), true},
		{"management events", trail(cloudtrailtypes.AdvancedEventSelector{FieldSelectors: []fieldSelector{equals("eventCategory", "Management")}}), false},
		{"another resource type", trail(cloudtrailtypes.AdvancedEventSelector{FieldSelectors: []fieldSelector{equals("resources.type", "AWS::Lambda::Function")}}), false},
		{"write only", trail(advanced(equals("readOnly", "false"))), true},
		{"read only", trail(advanced(equals("readOnly", "true"))), false},

		{"this bucket", trail(arn(fieldSelector{StartsWith: []string{bucket}})), true},
		{"this bucket among others", trail(arn(fieldSelector{StartsWith: []string{"arn:aws:s3:::other-bucket/", bucket}})), true},
		{"another bucket", trail(arn(fieldSelector{StartsWith: []string{"arn:aws:s3:::other-bucket/"}})), false},
		{"a bucket with a longer name", trail(arn(fieldSelector{StartsWith: []string{"arn:aws:s3:::my-bucket-2/"}})), false},
		{"one key prefix", trail(arn(fieldSelector{StartsWith: []string{bucket + "logs/"}})), false},
		{"one object", trail(arn(fieldSelector{Equals: []string{bucket + "a.txt"}})), false},
		{"one key suffix", trail(arn(fieldSelector{EndsWith: []string{".txt"}})), false},
		{"all but this bucket", trail(arn(fieldSelector{NotStartsWith: []string{bucket}})), false},
		{"all but a key prefix", trail(arn(fieldSelector{NotStartsWith: []string{bucket + "tmp/"}})), false},
		{"all but one object", trail(arn(fieldSelector{NotEquals: []string{bucket + "a.txt"}})), false},
		{"all but one key suffix", trail(arn(fieldSelector{NotEndsWith: []string{".tmp"}})), false},
		{"all but another bucket", trail(arn(fieldSelector{NotStartsWith: []string{"arn:aws:s3:::other-bucket/"}})), true},

		{"deletions by name", trail(advanced(equals("eventName", "DeleteObject", "DeleteObjects"))), true},
		{"deletions by name prefix", trail(advanced(field("eventName", fieldSelector{StartsWith: []string{"Delete"}}))), true},
		{"single deletions only", trail(advanced(equals("eventName", "DeleteObject"))), false},
		{"other event names", trail(advanced(equals("eventName", "PutObject"))), false},
		{"all but another event name", trail(advanced(field("eventName", fieldSelector{NotEquals: []string{"PutObject"}}))), true},
		{"deletions split over two selectors", trail(
			advanced(field("eventName", fieldSelector{NotEquals: []string{"DeleteObject"}})),
			advanced(equals("eventName", "DeleteObject"), field("eventType", fieldSelector{NotEquals: []string{"AwsServiceEvent"}})),
		), true},

		{"all but lifecycle events", trail(advanced(field("eventSource", fieldSelector{NotEquals: []string{"s3lifecycle.amazonaws.com"}}))), true},
		{"one caller", trail(advanced(equals("userIdentity.arn", "arn:aws:iam::123456789012:user/a"))), false},
		{"another selector covers the bucket", trail(advanced(equals("readOnly", "true")), advanced()), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := logsEvents(&tt.selectors, "my-bucket", deletionEvents); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLogsEventsByKind(t *testing.T) {
	equals := func(name string, values ...string) cloudtrailtypes.AdvancedFieldSelector {
		return cloudtrailtypes.AdvancedFieldSelector{Field: &name, Equals: values}
	}
	not := func(name string, values ...string) cloudtrailtypes.AdvancedFieldSelector {
		return cloudtrailtypes.AdvancedFieldSelector{Field: &name, NotEquals: values}
	}
	advanced := func(fields ...cloudtrailtypes.AdvancedFieldSelector) selectorsOutput {
		fields = append(fields, equals("resources.type", "AWS::S3::Object"))
		return selectorsOutput{AdvancedEventSelectors: []cloudtrailtypes.AdvancedEventSelector{{FieldSelectors: fields}}}
	}
	classic := func(readWrite cloudtrailtypes.ReadWriteType) selectorsOutput {
		return selectorsOutput{EventSelectors: []cloudtrailtypes.EventSelector{{
			ReadWriteType: readWrite,
			DataResources: []cloudtrailtypes.DataResource{{Type: ptr("AWS::S3::Object"), Values: []string{"arn:aws:s3:::my-bucket/"}}},
		}}}
	}

	tests := []struct {
		name                     string
		selectors                selectorsOutput
		deletions, writes, reads bool
	}{
		{"nothing", selectorsOutput{}, false, false, false},
		{"classic, all", classic(cloudtrailtypes.ReadWriteTypeAll), true, true, true},
		{"classic, not set", classic(""), true, true, true},
		{"classic, write only", classic(cloudtrailtypes.ReadWriteTypeWriteOnly), true, true, false},
		{"classic, read only", classic(cloudtrailtypes.ReadWriteTypeReadOnly), false, false, true},
		{"advanced, all", advanced(), true, true, true},
		{"advanced, write only", advanced(equals("readOnly", "false")), true, true, false},
		{"advanced, read only", advanced(equals("readOnly", "true")), false, false, true},
		{"advanced, deletions by name", advanced(equals("eventName", "DeleteObject", "DeleteObjects")), true, false, false},
		{"advanced, single write and read", advanced(equals("eventName", "PutObject", "GetObject")), false, false, false},
		{"advanced, all writes by name", advanced(equals("eventName", writeEvents.names...)), true, true, false},
		{"advanced, all reads by name", advanced(equals("eventName", readEvents.names...)), false, false, true},
		{"advanced, all but HeadObject", advanced(not("eventName", "HeadObject")), true, true, false},
		{"advanced, all but PutObject", advanced(not("eventName", "PutObject")), true, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for kind, want := range map[string]struct {
				events dataEvents
				want   bool
			}{"deletions": {deletionEvents, tt.deletions}, "writes": {writeEvents, tt.writes}, "reads": {readEvents, tt.reads}} {
				if got := logsEvents(&tt.selectors, "my-bucket", want.events); got != want.want {
					t.Errorf("%s: got %v, want %v", kind, got, want.want)
				}
			}
		})
	}
}
