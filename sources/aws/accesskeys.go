package aws

// IAM access key and user lifecycle calls: deactivating, reactivating and deleting a key, and deleting the user.
// Each builder returns the Call; the caller sets Scenario, Incident, Detections or Err on it and passes it to
// Event, the same way CreateAccessKey's records are built:
//
//	k := UpdateAccessKeyCall(account, user, keyID, KeyInactive)
//	k.Scenario, k.Incident = "...", inc
//	ev := Event(c, ts, actor, k)
//
// Record shapes follow the IAM API reference and a capture of real records (docs/decisions.md, "A rejected key
// leaves no CloudTrail record"): requestParameters hold the API's input members (userName, accessKeyId and, for
// UpdateAccessKey, status), responseElements is null because these operations return no data, and only DeleteUser
// lists the user in resources, as AWS::IAM::User. All three are global IAM calls, logged in us-east-1.
//   https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccessKey.html
//   https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteAccessKey.html
//   https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUser.html

// Access key statuses UpdateAccessKey accepts (StatusType in the IAM API reference).
const (
	KeyActive   = "Active"
	KeyInactive = "Inactive"
)

// iamCall is a write to IAM, a global service logged in us-east-1.
func iamCall(account, name string, params map[string]any) Call {
	return Call{Source: "iam.amazonaws.com", Name: name, Region: "us-east-1", Account: account, Params: params}
}

// keyParams are the request parameters naming one access key. user is "" for a root user's own key: the call then
// names no IAM user, as in a root CreateAccessKey.
func keyParams(user, keyID string) map[string]any {
	p := map[string]any{"accessKeyId": keyID}
	if user != "" {
		p["userName"] = user
	}
	return p
}

// UpdateAccessKeyCall is an IAM UpdateAccessKey that sets keyID of user to status (KeyActive or KeyInactive).
func UpdateAccessKeyCall(account, user, keyID, status string) Call {
	p := keyParams(user, keyID)
	p["status"] = status
	return iamCall(account, "UpdateAccessKey", p)
}

// DeleteAccessKeyCall is an IAM DeleteAccessKey of keyID of user.
func DeleteAccessKeyCall(account, user, keyID string) Call {
	return iamCall(account, "DeleteAccessKey", keyParams(user, keyID))
}

// DeleteUserCall is an IAM DeleteUser. Unlike the key calls, its record lists the user in resources.
func DeleteUserCall(account, user string) Call {
	k := iamCall(account, "DeleteUser", map[string]any{"userName": user})
	k.Resources = []any{map[string]any{"accountId": account, "type": "AWS::IAM::User", "ARN": "arn:aws:iam::" + account + ":user/" + user}}
	return k
}

// The error codes below are in the IAM API reference's error list for each operation. The reference gives no
// message text; the messages are the ones IAM returns in practice, unverified until a capture shows them.

// NoSuchAccessKey is the error of an UpdateAccessKey or DeleteAccessKey naming a key that does not exist
// (NoSuchEntity, HTTP 404).
func NoSuchAccessKey(keyID string) *ErrInfo {
	return &ErrInfo{Code: "NoSuchEntity", Message: "The Access Key with id " + keyID + " cannot be found."}
}

// NoSuchUser is the error of a DeleteUser naming a user that does not exist (NoSuchEntity).
func NoSuchUser(user string) *ErrInfo {
	return &ErrInfo{Code: "NoSuchEntity", Message: "The user with name " + user + " cannot be found."}
}

// UserHasKeys is the error of a DeleteUser while the user still has access keys (DeleteConflict, HTTP 409): IAM
// deletes no user that has keys, policies or other attached items.
func UserHasKeys() *ErrInfo {
	return &ErrInfo{Code: "DeleteConflict", Message: "Cannot delete entity, must delete access keys first."}
}
