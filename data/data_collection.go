package data

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cloudtrailtypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/privateerproj/privateer-sdk/config"
)

// Payload contains all AWS S3 bucket data required for evaluation steps.
type Payload struct {
	Config *config.Config

	// Bucket versioning configuration
	Versioning *VersioningData

	// Server-side encryption configuration
	Encryption *EncryptionData

	// Object Lock configuration
	ObjectLock *ObjectLockData

	// Public access block configuration
	PublicAccessBlock *PublicAccessBlockData

	// Access logging configuration
	Logging *LoggingData

	// Bucket policy analysis
	BucketPolicy *BucketPolicyData

	// CloudTrail data event logging
	CloudTrail *CloudTrailData

	// Access control lists
	ACL *ACLData

	// Lifecycle rules
	Lifecycle *LifecycleData

	// Cross-origin resource sharing rules
	CORS *CORSData

	// Replication rules
	Replication *ReplicationData

	// Sampled object version evidence for the versioning checks.
	// Nil when versioning is not enabled or the sample could not be listed.
	ObjectVersions *ObjectVersionsData

	// Resource metadata
	BucketName string
	Region     string
}

// ObjectVersionsData summarizes a sample of the bucket's object versions.
// Counts come from a bounded ListObjectVersions call, so they are evidence
// of observed behavior, not a full inventory.
type ObjectVersionsData struct {
	SampledCount          int // total entries sampled (versions + delete markers)
	NoncurrentCount       int // versions that are not the latest for their key
	ModifiedWithHistory   int // keys with a latest version plus noncurrent history
	DeleteMarkersRetained int // delete-marker keys that still retain data versions
}

// VersioningData contains S3 bucket versioning configuration.
type VersioningData struct {
	Status    *string // "Enabled", "Suspended", or ""
	MFADelete *string // "Enabled", "Disabled", or ""
}

// EncryptionData contains S3 bucket encryption configuration.
type EncryptionData struct {
	SSEAlgorithm     *string // "aws:kms", "AES256", "aws:kms:dsse"
	KMSMasterKeyID   *string
	BucketKeyEnabled *bool
}

// ObjectLockData contains S3 Object Lock configuration.
type ObjectLockData struct {
	Enabled          *bool
	DefaultRetention *RetentionData
}

// RetentionData contains Object Lock default retention settings.
type RetentionData struct {
	Mode  *string // "COMPLIANCE", "GOVERNANCE"
	Days  *int32
	Years *int32
}

// PublicAccessBlockData contains the bucket's S3 public access block
// configuration. S3 combines it with the account's, which the plugin does not
// read.
type PublicAccessBlockData struct {
	// True when the bucket has no configuration, so that all settings are off
	NotConfigured         bool
	BlockPublicAcls       *bool
	BlockPublicPolicy     *bool
	IgnorePublicAcls      *bool
	RestrictPublicBuckets *bool
}

// LoggingData contains S3 server access logging configuration.
type LoggingData struct {
	Enabled       bool
	TargetBucket  *string
	TargetPrefix  *string
	LogBucketTags map[string]string
}

// CloudTrailData describes what the running CloudTrail trails record. Each of
// the first three fields is the ARN of a trail whose event selectors cover that
// kind of event for every object in the bucket, or empty if there is none.
type CloudTrailData struct {
	DeletionsTrail string
	WritesTrail    string
	ReadsTrail     string
	// Buckets that the trails deliver their logs to
	LogBuckets []string
	// True when the plugin could not read some trail's selectors or status
	Incomplete bool
}

// Loader is the SDK-compatible entrypoint.
func Loader(cfg *config.Config) (any, error) {
	return LoadWithOptions(cfg)
}

// LoadWithOptions is the testable entrypoint with functional options.
func LoadWithOptions(cfg *config.Config, opts ...Option) (any, error) {
	options := &loaderOptions{}
	for _, opt := range opts {
		opt(options)
	}

	bucketName := cfg.GetString("bucketname")
	if bucketName == "" {
		return nil, fmt.Errorf("required config 'bucketname' is not provided")
	}

	payload := Payload{
		Config:     cfg,
		BucketName: bucketName,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Create clients if not injected
	var awsCfg aws.Config
	if options.s3Client == nil || options.cloudTrailClient == nil {
		var err error
		awsCfg, err = awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to load AWS config: %v", err)
		}
	}
	if options.s3Client == nil {
		options.s3Client = s3.NewFromConfig(awsCfg)
	}

	// Fetch bucket location (critical)
	region, err := fetchBucketLocation(ctx, options.s3Client, bucketName)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch bucket location: %v", err)
	}
	payload.Region = region

	// CloudTrail lists the trails of one region, and only those of the bucket's
	// region can record its data events.
	if options.cloudTrailClient == nil {
		options.cloudTrailClient = cloudtrail.NewFromConfig(awsCfg, func(o *cloudtrail.Options) { o.Region = region })
	}

	// Non-critical fetches: populate nil on failure
	payload.Versioning = fetchVersioning(ctx, options.s3Client, bucketName)
	payload.Encryption = fetchEncryption(ctx, options.s3Client, bucketName)
	payload.ObjectLock = fetchObjectLock(ctx, options.s3Client, bucketName)
	payload.PublicAccessBlock = fetchPublicAccessBlock(ctx, options.s3Client, bucketName)
	payload.Logging = fetchLogging(ctx, options.s3Client, bucketName)
	payload.BucketPolicy = fetchBucketPolicy(ctx, options.s3Client, bucketName)
	payload.CloudTrail = fetchCloudTrail(ctx, options.cloudTrailClient, bucketName, region)
	payload.ACL = fetchACL(ctx, options.s3Client, bucketName)
	payload.Lifecycle = fetchLifecycle(ctx, options.s3Client, bucketName)
	payload.CORS = fetchCORS(ctx, options.s3Client, bucketName)
	payload.Replication = fetchReplication(ctx, options.s3Client, bucketName)
	if payload.Versioning != nil && payload.Versioning.Status != nil && *payload.Versioning.Status == "Enabled" {
		payload.ObjectVersions = fetchObjectVersions(ctx, options.s3Client, bucketName)
	}

	return payload, nil
}

// objectVersionSampleLimit bounds the version listing so large buckets do not
// stall the loader; the sample only needs to observe versioning behavior.
const objectVersionSampleLimit int32 = 1000

func fetchObjectVersions(ctx context.Context, client S3Client, bucketName string) *ObjectVersionsData {
	limit := objectVersionSampleLimit
	resp, err := client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
		Bucket:  &bucketName,
		MaxKeys: &limit,
	})
	if err != nil {
		return nil
	}

	type keyHistory struct {
		latest     bool
		noncurrent int
	}
	histories := map[string]*keyHistory{}

	sample := &ObjectVersionsData{SampledCount: len(resp.Versions) + len(resp.DeleteMarkers)}
	for _, version := range resp.Versions {
		if version.Key == nil {
			continue
		}
		history := histories[*version.Key]
		if history == nil {
			history = &keyHistory{}
			histories[*version.Key] = history
		}
		if version.IsLatest != nil && *version.IsLatest {
			history.latest = true
		} else {
			history.noncurrent++
			sample.NoncurrentCount++
		}
	}

	for _, history := range histories {
		if history.latest && history.noncurrent > 0 {
			sample.ModifiedWithHistory++
		}
	}

	markerKeys := map[string]bool{}
	for _, marker := range resp.DeleteMarkers {
		if marker.Key != nil {
			markerKeys[*marker.Key] = true
		}
	}
	for key := range markerKeys {
		if histories[key] != nil {
			sample.DeleteMarkersRetained++
		}
	}
	return sample
}

func fetchBucketLocation(ctx context.Context, client S3Client, bucketName string) (string, error) {
	resp, err := client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{
		Bucket: &bucketName,
	})
	if err != nil {
		return "", err
	}

	switch resp.LocationConstraint {
	case "":
		// Empty LocationConstraint means us-east-1
		return "us-east-1", nil
	case s3types.BucketLocationConstraintEu:
		// Old buckets in eu-west-1 can have EU
		return "eu-west-1", nil
	}
	return string(resp.LocationConstraint), nil
}

func fetchVersioning(ctx context.Context, client S3Client, bucketName string) *VersioningData {
	resp, err := client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{
		Bucket: &bucketName,
	})
	if err != nil {
		return nil
	}

	v := &VersioningData{}
	status := string(resp.Status)
	if status != "" {
		v.Status = &status
	}
	mfaDelete := string(resp.MFADelete)
	if mfaDelete != "" {
		v.MFADelete = &mfaDelete
	}
	return v
}

func fetchEncryption(ctx context.Context, client S3Client, bucketName string) *EncryptionData {
	resp, err := client.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{
		Bucket: &bucketName,
	})
	if err != nil {
		return nil
	}

	if resp.ServerSideEncryptionConfiguration == nil || len(resp.ServerSideEncryptionConfiguration.Rules) == 0 {
		return nil
	}

	rule := resp.ServerSideEncryptionConfiguration.Rules[0]
	enc := &EncryptionData{}
	if rule.ApplyServerSideEncryptionByDefault != nil {
		algo := string(rule.ApplyServerSideEncryptionByDefault.SSEAlgorithm)
		enc.SSEAlgorithm = &algo
		if rule.ApplyServerSideEncryptionByDefault.KMSMasterKeyID != nil {
			enc.KMSMasterKeyID = rule.ApplyServerSideEncryptionByDefault.KMSMasterKeyID
		}
	}
	enc.BucketKeyEnabled = rule.BucketKeyEnabled
	return enc
}

func fetchObjectLock(ctx context.Context, client S3Client, bucketName string) *ObjectLockData {
	resp, err := client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{
		Bucket: &bucketName,
	})
	if err != nil {
		return nil
	}

	if resp.ObjectLockConfiguration == nil {
		return nil
	}

	enabled := resp.ObjectLockConfiguration.ObjectLockEnabled == s3types.ObjectLockEnabledEnabled
	ol := &ObjectLockData{
		Enabled: &enabled,
	}

	if resp.ObjectLockConfiguration.Rule != nil && resp.ObjectLockConfiguration.Rule.DefaultRetention != nil {
		dr := resp.ObjectLockConfiguration.Rule.DefaultRetention
		ret := &RetentionData{}
		mode := string(dr.Mode)
		if mode != "" {
			ret.Mode = &mode
		}
		if dr.Days != nil {
			ret.Days = dr.Days
		}
		if dr.Years != nil {
			ret.Years = dr.Years
		}
		ol.DefaultRetention = ret
	}

	return ol
}

func fetchPublicAccessBlock(ctx context.Context, client S3Client, bucketName string) *PublicAccessBlockData {
	resp, err := client.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{
		Bucket: &bucketName,
	})
	if isNotConfigured(err, "NoSuchPublicAccessBlockConfiguration") {
		off := false
		return &PublicAccessBlockData{NotConfigured: true, BlockPublicAcls: &off, BlockPublicPolicy: &off, IgnorePublicAcls: &off, RestrictPublicBuckets: &off}
	}
	if err != nil {
		return nil
	}

	if resp.PublicAccessBlockConfiguration == nil {
		return nil
	}

	cfg := resp.PublicAccessBlockConfiguration
	return &PublicAccessBlockData{
		BlockPublicAcls:       cfg.BlockPublicAcls,
		BlockPublicPolicy:     cfg.BlockPublicPolicy,
		IgnorePublicAcls:      cfg.IgnorePublicAcls,
		RestrictPublicBuckets: cfg.RestrictPublicBuckets,
	}
}

func fetchLogging(ctx context.Context, client S3Client, bucketName string) *LoggingData {
	resp, err := client.GetBucketLogging(ctx, &s3.GetBucketLoggingInput{
		Bucket: &bucketName,
	})
	if err != nil {
		return nil
	}

	logging := &LoggingData{}
	if resp.LoggingEnabled != nil {
		logging.Enabled = true
		logging.TargetBucket = resp.LoggingEnabled.TargetBucket
		logging.TargetPrefix = resp.LoggingEnabled.TargetPrefix

		// Fetch tags of the log bucket
		if resp.LoggingEnabled.TargetBucket != nil {
			logging.LogBucketTags = fetchBucketTags(ctx, client, *resp.LoggingEnabled.TargetBucket)
		}
	}

	return logging
}

func fetchBucketTags(ctx context.Context, client S3Client, bucketName string) map[string]string {
	resp, err := client.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{
		Bucket: &bucketName,
	})
	if err != nil {
		return nil
	}

	tags := make(map[string]string)
	for _, tag := range resp.TagSet {
		if tag.Key != nil && tag.Value != nil {
			tags[*tag.Key] = *tag.Value
		}
	}
	return tags
}

func fetchCloudTrail(ctx context.Context, client CloudTrailClient, bucketName, region string) *CloudTrailData {
	trails, err := client.DescribeTrails(ctx, &cloudtrail.DescribeTrailsInput{})
	if err != nil {
		return nil
	}

	ct := &CloudTrailData{}
	for _, trail := range trails.TrailList {
		if trail.TrailARN == nil {
			continue
		}

		// A stopped trail keeps its selectors but records nothing.
		status, err := client.GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{
			Name: trail.TrailARN,
		})
		if err != nil || status.IsLogging == nil {
			ct.Incomplete = true
			continue
		}
		if !*status.IsLogging {
			continue
		}
		if trail.S3BucketName != nil && !slices.Contains(ct.LogBuckets, *trail.S3BucketName) {
			ct.LogBuckets = append(ct.LogBuckets, *trail.S3BucketName)
		}

		// S3 sends data events only to trails in the bucket's region and to
		// multi-region trails.
		if !aws.ToBool(trail.IsMultiRegionTrail) && aws.ToString(trail.HomeRegion) != region {
			continue
		}

		selectors, err := client.GetEventSelectors(ctx, &cloudtrail.GetEventSelectorsInput{
			TrailName: trail.TrailARN,
		})
		if err != nil {
			ct.Incomplete = true
			continue
		}
		if ct.DeletionsTrail == "" && logsEvents(selectors, bucketName, deletionEvents) {
			ct.DeletionsTrail = *trail.TrailARN
		}
		if ct.WritesTrail == "" && logsEvents(selectors, bucketName, writeEvents) {
			ct.WritesTrail = *trail.TrailARN
		}
		if ct.ReadsTrail == "" && logsEvents(selectors, bucketName, readEvents) {
			ct.ReadsTrail = *trail.TrailARN
		}
	}

	return ct
}

// dataEvents is a kind of S3 data event: its names, and whether CloudTrail
// counts them as read events.
type dataEvents struct {
	readOnly bool
	names    []string
}

// The names are those that CloudTrail logs for the AWS::S3::Object type, from
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html
var (
	deletionEvents = dataEvents{names: []string{"DeleteObject", "DeleteObjects"}}

	writeEvents = dataEvents{names: []string{
		"AbortMultipartUpload", "CompleteMultipartUpload", "CopyObject", "CreateMultipartUpload",
		"DeleteObject", "DeleteObjectAnnotation", "DeleteObjectTagging", "DeleteObjects",
		"PutObject", "PutObjectAcl", "PutObjectAnnotation", "PutObjectLegalHold",
		"PutObjectRetention", "PutObjectTagging", "RestoreObject", "UpdateObjectEncryption",
		"UploadPart", "UploadPartCopy",
	}}

	readEvents = dataEvents{readOnly: true, names: []string{
		"GetObject", "GetObjectAcl", "GetObjectAnnotation", "GetObjectAttributes",
		"GetObjectLegalHold", "GetObjectRetention", "GetObjectTagging", "GetObjectTorrent",
		"HeadBucket", "HeadObject", "ListObjectAnnotations", "ListObjectVersions",
		"ListObjects", "ListParts", "SelectObjectContent",
	}}
)

// logsEvents reports whether a trail's event selectors cover all events of a
// kind for every object in the bucket. The selectors can share the work, for
// example with one selector per event name.
func logsEvents(selectors *cloudtrail.GetEventSelectorsOutput, bucketName string, events dataEvents) bool {
	objectPrefix := fmt.Sprintf("arn:aws:s3:::%s/", bucketName)
	if slices.ContainsFunc(selectors.EventSelectors, func(es cloudtrailtypes.EventSelector) bool {
		return classicSelectorCovers(es, objectPrefix, events.readOnly)
	}) {
		return true
	}
	return !slices.ContainsFunc(events.names, func(eventName string) bool {
		return !slices.ContainsFunc(selectors.AdvancedEventSelectors, func(aes cloudtrailtypes.AdvancedEventSelector) bool {
			return advancedSelectorCovers(aes, objectPrefix, eventName, events.readOnly)
		})
	})
}

// classicSelectorCovers reports whether a classic event selector logs read or
// write events for every object whose ARN starts with objectPrefix.
func classicSelectorCovers(es cloudtrailtypes.EventSelector, objectPrefix string, readOnly bool) bool {
	excluded := cloudtrailtypes.ReadWriteTypeReadOnly
	if readOnly {
		excluded = cloudtrailtypes.ReadWriteTypeWriteOnly
	}
	if es.ReadWriteType == excluded {
		return false
	}
	return slices.ContainsFunc(es.DataResources, func(dr cloudtrailtypes.DataResource) bool {
		if dr.Type == nil || *dr.Type != "AWS::S3::Object" {
			return false
		}
		// "arn:aws:s3" stands for all buckets in the account. A value with a
		// key prefix after the bucket covers only some of its objects.
		return slices.ContainsFunc(dr.Values, func(value string) bool {
			return value == "arn:aws:s3" || value == "arn:aws:s3:::" || value == objectPrefix
		})
	})
}

// advancedSelectorCovers reports whether an advanced event selector logs the
// given S3 data event for every object whose ARN starts with objectPrefix.
// An event has to match all fields of a selector.
func advancedSelectorCovers(aes cloudtrailtypes.AdvancedEventSelector, objectPrefix, eventName string, readOnly bool) bool {
	event := map[string]string{
		"eventCategory":  "Data",
		"resources.type": "AWS::S3::Object",
		"readOnly":       strconv.FormatBool(readOnly),
		"eventName":      eventName,
		"eventSource":    "s3.amazonaws.com",
		"eventType":      "AwsApiCall",
	}
	hasType := false
	for _, fs := range aes.FieldSelectors {
		if fs.Field == nil {
			return false
		}
		if *fs.Field == "resources.ARN" {
			if !matchesEveryObject(fs, objectPrefix) {
				return false
			}
			continue
		}
		// Any other field, such as userIdentity.arn, limits the selector to
		// some of the requests.
		value, known := event[*fs.Field]
		if !known || !matchesValue(fs, value) {
			return false
		}
		hasType = hasType || *fs.Field == "resources.type"
	}
	return hasType
}

// matchesValue applies a field selector to the value an event has in that
// field. Any of the Not operators excludes the event, and of the other
// operators, if there are some, one has to match.
func matchesValue(fs cloudtrailtypes.AdvancedFieldSelector, value string) bool {
	is := func(v string) bool { return value == v }
	startsWith := func(v string) bool { return strings.HasPrefix(value, v) }
	endsWith := func(v string) bool { return strings.HasSuffix(value, v) }

	if slices.ContainsFunc(fs.NotEquals, is) || slices.ContainsFunc(fs.NotStartsWith, startsWith) || slices.ContainsFunc(fs.NotEndsWith, endsWith) {
		return false
	}
	if len(fs.Equals)+len(fs.StartsWith)+len(fs.EndsWith) == 0 {
		return true
	}
	return slices.ContainsFunc(fs.Equals, is) || slices.ContainsFunc(fs.StartsWith, startsWith) || slices.ContainsFunc(fs.EndsWith, endsWith)
}

// matchesEveryObject applies a resources.ARN field selector to all ARNs that
// start with objectPrefix.
func matchesEveryObject(fs cloudtrailtypes.AdvancedFieldSelector, objectPrefix string) bool {
	// An object can have any key, so NotEndsWith always excludes some.
	if len(fs.NotEndsWith) > 0 {
		return false
	}
	if slices.ContainsFunc(fs.NotEquals, func(v string) bool { return strings.HasPrefix(v, objectPrefix) }) {
		return false
	}
	if slices.ContainsFunc(fs.NotStartsWith, func(v string) bool {
		return strings.HasPrefix(v, objectPrefix) || strings.HasPrefix(objectPrefix, v)
	}) {
		return false
	}
	if len(fs.Equals)+len(fs.StartsWith)+len(fs.EndsWith) == 0 {
		return true
	}
	return slices.ContainsFunc(fs.StartsWith, func(v string) bool { return strings.HasPrefix(objectPrefix, v) })
}
