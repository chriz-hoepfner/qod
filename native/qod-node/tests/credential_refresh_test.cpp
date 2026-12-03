// Tests for the credential refresh (credential_refresh.hpp). The schedule and the static copy are checked
// with plain values. The engine part runs the release httpfs and aws extensions: a secret created with
// PROVIDER credential_chain and REFRESH 'auto' from a profile whose credential_process hands out new keys
// on every rotation, then the node's lock-down (enable_external_access = false). It shows that DuckDB's own
// refresh (replaying refresh_info through the provider) is refused from then on, and that the refresher
// installs the rotated keys anyway, leaves every other secret alone, and keeps a secret's keys when its
// refresh fails. Built with -DQOD_NODE_TESTS=ON, run by CTest. Exits 77 (CTest's skip) when httpfs or aws
// cannot be installed on this host, and on Windows (the credential_process script is a POSIX shell one).

#include "credential_refresh.hpp"
#include "duckdb.hpp"
#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

#ifndef _WIN32
#include <unistd.h>
#endif

namespace {

int failures = 0;

void Expect(bool condition, const std::string &what) {
	if (!condition) {
		std::cerr << "FAIL: " << what << std::endl;
		failures++;
	}
}

constexpr int64_t kMinuteMs = 60 * 1000;
constexpr int64_t kHourMs = 60 * kMinuteMs;

//! A copy of the secret `name` in temporary storage, or nullptr.
duckdb::unique_ptr<duckdb::KeyValueSecret> Read(duckdb::DatabaseInstance &db, const std::string &name) {
	duckdb::Connection con(db);
	duckdb::unique_ptr<duckdb::KeyValueSecret> copy;
	con.context->RunFunctionInTransaction([&] {
		auto entry = duckdb::SecretManager::Get(*con.context)
		                 .GetSecretByName(duckdb::CatalogTransaction::GetSystemCatalogTransaction(*con.context), name,
		                                  duckdb::SecretManager::TEMPORARY_STORAGE_NAME);
		if (entry) {
			copy = duckdb::make_uniq<duckdb::KeyValueSecret>(entry->secret->Cast<duckdb::KeyValueSecret>());
		}
	});
	return copy;
}

//! The value of `key` in `secret` as text, "<missing>" when it has none.
std::string Key(const duckdb::KeyValueSecret &secret, const std::string &key) {
	duckdb::Value value;
	return secret.TryGetValue(duckdb::Identifier(key), value) ? value.ToString() : "<missing>";
}

std::string KeyOf(duckdb::DatabaseInstance &db, const std::string &name, const std::string &key) {
	auto secret = Read(db, name);
	return secret ? Key(*secret, key) : "<no secret>";
}

//! The name and key id of the secret DuckDB signs `url` with, or "<none>".
std::string Signer(duckdb::DatabaseInstance &db, const std::string &url) {
	duckdb::Connection con(db);
	std::string signer = "<none>";
	con.context->RunFunctionInTransaction([&] {
		auto match = duckdb::SecretManager::Get(*con.context)
		                 .LookupSecret(duckdb::CatalogTransaction::GetSystemCatalogTransaction(*con.context), url, "s3");
		if (match.HasMatch()) {
			auto &secret = match.GetSecret().Cast<duckdb::KeyValueSecret>();
			signer = secret.GetName().GetIdentifierName() + " " + Key(secret, "key_id");
		}
	});
	return signer;
}

void Run(duckdb::Connection &con, const std::string &sql) {
	auto result = con.Query(sql);
	Expect(!result->HasError(), sql + ": " + (result->HasError() ? result->GetError() : ""));
}

bool Loads(duckdb::Connection &con, const std::string &extension) {
	return !con.Query("INSTALL " + extension)->HasError() && !con.Query("LOAD " + extension)->HasError();
}

void Write(const std::string &path, const std::string &text) {
	std::ofstream out(path, std::ios::trunc);
	out << text;
}

//! credential_process output for rotation `n`, expiring at `expiration_ms`.
std::string ProcessCredentials(int n, int64_t expiration_ms) {
	auto expiration = duckdb::Timestamp::ToString(duckdb::Timestamp::FromEpochMs(expiration_ms / 1000 * 1000));
	expiration[10] = 'T';
	return "{\"Version\": 1, \"AccessKeyId\": \"AKIAQODREFRESH0000" + std::to_string(n) +
	       "\", \"SecretAccessKey\": \"qod-test-secret-" + std::to_string(n) + "\", \"SessionToken\": \"qod-test-token-" +
	       std::to_string(n) + "\", \"Expiration\": \"" + expiration + "Z\"}\n";
}

//! A secret as an init statement would leave it, for the scheduling checks: credential_chain, with
//! refresh_info, the given key id and, when not 0, an expiry.
void Register(duckdb::DatabaseInstance &db, const std::string &name, const std::string &key_id,
              int64_t expiration_ms) {
	auto secret = duckdb::make_uniq<duckdb::KeyValueSecret>(duckdb::vector<std::string> {"s3://qod-fake/"},
	                                                        duckdb::Identifier("s3"),
	                                                        duckdb::Identifier("credential_chain"),
	                                                        duckdb::Identifier(name));
	secret->redact_keys = {"secret", "session_token"};
	secret->secret_map["key_id"] = duckdb::Value(key_id);
	secret->secret_map["secret"] = duckdb::Value("s-" + key_id);
	secret->secret_map["session_token"] = duckdb::Value("t-" + key_id);
	secret->secret_map["region"] = duckdb::Value("eu-central-1");
	if (expiration_ms != 0) {
		secret->secret_map["expiration_epoch_ms"] = duckdb::Value::BIGINT(expiration_ms);
	}
	duckdb::child_list_t<duckdb::Value> options {{"refresh", duckdb::Value("auto")},
	                                             {"region", duckdb::Value("eu-central-1")}};
	secret->secret_map["refresh_info"] = duckdb::Value::STRUCT(options);
	duckdb::Connection con(db);
	con.context->RunFunctionInTransaction([&] {
		duckdb::SecretManager::Get(*con.context)
		    .RegisterSecret(duckdb::CatalogTransaction::GetSystemCatalogTransaction(*con.context), std::move(secret),
		                    duckdb::OnCreateConflict::REPLACE_ON_CONFLICT, duckdb::SecretPersistType::TEMPORARY,
		                    duckdb::SecretManager::TEMPORARY_STORAGE_NAME);
	});
}

void TestSchedule() {
	const int64_t now = 1764750000000;
	Expect(qod::NextRefreshMs(now + 2 * kHourMs, now) == now + 2 * kHourMs - qod::kRefreshBeforeExpiryMs,
	       "credentials expiring in 2 h are refreshed 15 min before they expire");
	Expect(qod::NextRefreshMs(now + 10 * kMinuteMs, now) == now + qod::kRefreshRetryMs,
	       "credentials expiring in 10 min are refreshed again in a minute");
	Expect(qod::NextRefreshMs(now - kMinuteMs, now) == now + qod::kRefreshRetryMs,
	       "expired credentials are refreshed again in a minute");
	Expect(qod::NextRefreshMs(std::nullopt, now) == now + qod::kRefreshWithoutExpiryMs,
	       "credentials without an expiry are refreshed every 15 min");
}

void TestStaticCopy() {
	duckdb::KeyValueSecret fresh(duckdb::vector<std::string> {"s3://qod-a/", "s3://qod-b/"}, duckdb::Identifier("s3"),
	                             duckdb::Identifier("credential_chain"), duckdb::Identifier("qod_ice_t"));
	fresh.redact_keys = {"secret", "session_token"};
	fresh.secret_map["key_id"] = duckdb::Value("AKIAQODCOPY");
	fresh.secret_map["secret"] = duckdb::Value("copy-secret");
	fresh.secret_map["session_token"] = duckdb::Value("copy-token");
	fresh.secret_map["region"] = duckdb::Value("eu-central-1");
	fresh.secret_map["endpoint"] = duckdb::Value("s3.amazonaws.com");
	fresh.secret_map["expiration_epoch_ms"] = duckdb::Value::BIGINT(1764750000000);
	duckdb::child_list_t<duckdb::Value> options {{"refresh", duckdb::Value("auto")}};
	fresh.secret_map["refresh_info"] = duckdb::Value::STRUCT(options);

	auto copy = qod::StaticCopy(fresh);
	auto &kv = copy->Cast<duckdb::KeyValueSecret>();
	Expect(Key(kv, "refresh_info") == "<missing>", "the static copy drops refresh_info");
	for (auto key : {"key_id", "secret", "session_token", "region", "endpoint", "expiration_epoch_ms"}) {
		Expect(Key(kv, key) == Key(fresh, key), std::string("the static copy keeps ") + key);
	}
	Expect(kv.secret_map.size() == fresh.secret_map.size() - 1, "the static copy adds no key");
	Expect(kv.redact_keys == fresh.redact_keys, "the static copy keeps the redaction");
	Expect(kv.GetName().GetIdentifierName() == "qod_ice_t" && kv.GetType().GetIdentifierName() == "s3" &&
	           kv.GetProvider().GetIdentifierName() == "credential_chain" && kv.GetScope() == fresh.GetScope(),
	       "the static copy keeps the name, type, provider and scope");
}

//! The refresher's schedule against a fake source, on secrets registered as the init SQL leaves them.
void TestScheduledRefresh() {
	duckdb::DuckDB db(nullptr);
	duckdb::Connection con(db);
	Run(con, "LOAD httpfs");
	const int64_t expiry = 1764750000000;
	Register(*db.instance, "qod_fake", "K1", expiry);
	Register(*db.instance, "qod_fake_no_expiry", "N1", 0);

	auto secrets = qod::FindChainSecrets(*db.instance);
	Expect(secrets.size() == 2, "both credential_chain secrets with refresh_info are found");
	for (auto &secret : secrets) {
		Expect(secret.options.count("region") == 1 && secret.options.at("region").ToString() == "eu-central-1",
		       "a found secret carries the options of its refresh_info");
		Expect(secret.storage == duckdb::SecretManager::TEMPORARY_STORAGE_NAME, "a found secret names its storage");
		Expect(secret.scope == duckdb::vector<std::string> {"s3://qod-fake/"}, "a found secret carries its scope");
	}

	int64_t now = expiry - 20 * kMinuteMs;
	int calls = 0;
	bool fail = false;
	bool keyless = false;
	std::string next_key = "K2";
	int64_t next_expiry = expiry + kHourMs;
	auto resolve = [&](const qod::ChainSecret &secret) {
		calls++;
		if (fail) {
			throw std::runtime_error("the source is down");
		}
		auto fresh = Read(*db.instance, secret.name.GetIdentifierName());
		if (secret.name.GetIdentifierName() == "qod_fake") {
			fresh->secret_map["key_id"] = duckdb::Value(next_key);
			fresh->secret_map["expiration_epoch_ms"] = duckdb::Value::BIGINT(next_expiry);
		} else {
			fresh->secret_map["key_id"] = duckdb::Value("N2");
		}
		if (keyless) {
			fresh->secret_map.erase("key_id");
		}
		return fresh;
	};
	qod::CredentialRefresher refresher(*db.instance, secrets, resolve, [&] { return now; });

	Expect(refresher.RefreshDue() == 0 && calls == 0, "nothing is refreshed 20 min before the expiry");

	now = expiry - 10 * kMinuteMs;
	fail = true;
	Expect(refresher.RefreshDue() == 0 && calls == 1, "a failed refresh replaces nothing");
	Expect(KeyOf(*db.instance, "qod_fake", "key_id") == "K1", "a failed refresh keeps the current keys");

	now += 30 * 1000;
	Expect(refresher.RefreshDue() == 0 && calls == 1, "a failed refresh is not tried again within a minute");

	now += 31 * 1000;
	fail = false;
	keyless = true;
	Expect(refresher.RefreshDue() == 0 && calls == 2, "a secret without a key id replaces nothing");
	Expect(KeyOf(*db.instance, "qod_fake", "key_id") == "K1", "a secret without a key id keeps the current keys");

	now += 61 * 1000;
	keyless = false;
	Expect(refresher.RefreshDue() == 1 && calls == 3, "a failed refresh is tried again after a minute");
	Expect(KeyOf(*db.instance, "qod_fake", "key_id") == "K2", "the retried refresh installs the new keys");
	Expect(KeyOf(*db.instance, "qod_fake", "refresh_info") == "<missing>", "the installed secret has no refresh_info");
	Expect(KeyOf(*db.instance, "qod_fake", "expiration_epoch_ms") == std::to_string(next_expiry),
	       "the installed secret names the new expiry");
	Expect(KeyOf(*db.instance, "qod_fake_no_expiry", "key_id") == "N1",
	       "a secret without an expiry is not due before 15 min");

	now = expiry + kHourMs - 10 * kMinuteMs;
	Expect(refresher.RefreshDue() == 1 && calls == 5,
	       "the source's unchanged keys replace nothing; the secret without an expiry is refreshed after 15 min");
	Expect(KeyOf(*db.instance, "qod_fake_no_expiry", "key_id") == "N2", "the secret without an expiry got new keys");

	now += 30 * 1000;
	Expect(refresher.RefreshDue() == 0 && calls == 5, "unchanged keys due for a refresh are tried again after a minute");
	now += 31 * 1000;
	next_key = "K3";
	next_expiry = expiry + 2 * kHourMs;
	Expect(refresher.RefreshDue() == 1 && calls == 6, "rotated keys replace the secret on the next try");
	Expect(KeyOf(*db.instance, "qod_fake", "key_id") == "K3", "the secret carries the rotated keys");
}

#ifndef _WIN32
//! The refresh through the real credential_chain provider, under the node's lock-down.
int TestChainUnderLockDown() {
	char dir_template[] = "/tmp/qod-credential-refresh-XXXXXX";
	auto dir_name = mkdtemp(dir_template);
	if (!dir_name) {
		Expect(false, "mkdtemp");
		return 1;
	}
	std::string dir(dir_name);
	const int64_t now = duckdb::Timestamp::GetEpochMs(duckdb::Timestamp::GetCurrentTimestamp());
	Write(dir + "/1.json", ProcessCredentials(1, now + kHourMs));
	Write(dir + "/2.json", ProcessCredentials(2, now + 2 * kHourMs));
	Write(dir + "/rotation", "1");
	Write(dir + "/credentials.sh", "#!/bin/sh\nexec cat \"" + dir + "/$(cat \"" + dir + "/rotation\").json\"\n");
	Write(dir + "/config", "[default]\ncredential_process = sh " + dir + "/credentials.sh\n");
	setenv("AWS_CONFIG_FILE", (dir + "/config").c_str(), 1);
	setenv("AWS_SHARED_CREDENTIALS_FILE", (dir + "/no-credentials").c_str(), 1);
	setenv("AWS_EC2_METADATA_DISABLED", "true", 1);
	for (auto name : {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE",
	                  "AWS_DEFAULT_PROFILE", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
	                  "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN"}) {
		unsetenv(name);
	}

	duckdb::DuckDB db(nullptr);
	duckdb::Connection con(db);
	if (!Loads(con, "httpfs") || !Loads(con, "aws")) {
		std::cout << "SKIP: httpfs or aws cannot be installed on this host" << std::endl;
		return 77;
	}
	auto directory_chunk = con.Query("SELECT current_setting('extension_directory')")->FetchRaw();
	auto directory_setting = directory_chunk ? directory_chunk->GetValue(0, 0) : duckdb::Value();
	auto extension_directory = directory_setting.IsNull() ? std::string() : directory_setting.ToString();

	Run(con, "CREATE SECRET qod_ice_t (TYPE s3, PROVIDER credential_chain, REFRESH 'auto', REGION 'eu-central-1', "
	         "SCOPE 's3://qod-refresh-test/')");
	Run(con, "CREATE SECRET qod_chain_once (TYPE s3, PROVIDER credential_chain, SCOPE 's3://qod-once/')");
	Run(con, "CREATE SECRET qod_static (TYPE s3, KEY_ID 'AKIAQODSTATIC', SECRET 'static', SCOPE 's3://qod-static/')");
	Expect(KeyOf(*db.instance, "qod_ice_t", "key_id") == "AKIAQODREFRESH00001",
	       "the init SQL's secret holds the first rotation's keys");
	Expect(KeyOf(*db.instance, "qod_ice_t", "expiration_epoch_ms") != "<missing>",
	       "the aws extension records the credential_process expiry");

	Run(con, "SET enable_external_access = false");
	Write(dir + "/rotation", "2");

	auto secrets = qod::FindChainSecrets(*db.instance);
	Expect(secrets.size() == 1 && secrets[0].name.GetIdentifierName() == "qod_ice_t",
	       "only the credential_chain secret with REFRESH 'auto' is found");
	if (secrets.size() != 1) {
		return 1;
	}

	// DuckDB's own refresh, as httpfs and iceberg run it: refused under the lock-down.
	{
		duckdb::CreateSecretInput replay;
		replay.type = secrets[0].type;
		replay.provider = duckdb::Identifier("credential_chain");
		replay.name = secrets[0].name;
		replay.scope = secrets[0].scope;
		replay.options = secrets[0].options;
		replay.storage_type = duckdb::Identifier(secrets[0].storage);
		replay.on_conflict = duckdb::OnCreateConflict::REPLACE_ON_CONFLICT;
		replay.persist_type = duckdb::SecretPersistType::TEMPORARY;
		std::string refused;
		try {
			con.context->RunFunctionInTransaction(
			    [&] { duckdb::SecretManager::Get(*con.context).CreateSecret(*con.context, replay); });
		} catch (std::exception &error) {
			refused = duckdb::ErrorData(error).RawMessage();
		}
		Expect(refused.find("external access") != std::string::npos,
		       "DuckDB's replay of refresh_info is refused once external access is off");
		Expect(KeyOf(*db.instance, "qod_ice_t", "key_id") == "AKIAQODREFRESH00001",
		       "the refused replay leaves the first rotation's keys");
	}

	qod::ExtensionPolicy policy;
	int64_t clock = now + kHourMs - 10 * kMinuteMs;
	qod::CredentialRefresher refresher(*db.instance, secrets,
	                                   qod::PrivateDatabaseResolver(policy, extension_directory), [&] { return clock; });
	Expect(refresher.RefreshDue() == 1, "the refresher replaces the secret 10 min before it expires");
	auto refreshed = Read(*db.instance, "qod_ice_t");
	Expect(refreshed != nullptr, "the refreshed secret exists");
	if (refreshed) {
		Expect(Key(*refreshed, "key_id") == "AKIAQODREFRESH00002", "the refreshed secret holds the rotated key id");
		Expect(Key(*refreshed, "secret") == "qod-test-secret-2", "the refreshed secret holds the rotated secret");
		Expect(Key(*refreshed, "session_token") == "qod-test-token-2",
		       "the refreshed secret holds the rotated session token");
		Expect(Key(*refreshed, "region") == "eu-central-1", "the refreshed secret keeps its region");
		Expect(Key(*refreshed, "refresh_info") == "<missing>", "the refreshed secret has no refresh_info");
		Expect(refreshed->GetScope() == duckdb::vector<std::string> {"s3://qod-refresh-test/"},
		       "the refreshed secret keeps its scope");
		Expect(refreshed->redact_keys.count("secret") == 1 && refreshed->redact_keys.count("session_token") == 1,
		       "the refreshed secret redacts its secret and session token");
	}
	Expect(Signer(*db.instance, "s3://qod-refresh-test/sales/data.parquet") == "qod_ice_t AKIAQODREFRESH00002",
	       "a read of the secret's scope signs with the rotated keys");
	Expect(KeyOf(*db.instance, "qod_chain_once", "key_id") == "AKIAQODREFRESH00001",
	       "a credential_chain secret without REFRESH 'auto' is left alone");
	Expect(KeyOf(*db.instance, "qod_static", "key_id") == "AKIAQODSTATIC", "a static secret is left alone");

	Expect(refresher.RefreshDue() == 0, "the rotated keys are not due again at once");

	Write(dir + "/rotation", "3");
	clock = now + 2 * kHourMs - 10 * kMinuteMs;
	Expect(refresher.RefreshDue() == 0, "a failing credential_process replaces nothing");
	Expect(KeyOf(*db.instance, "qod_ice_t", "key_id") == "AKIAQODREFRESH00002",
	       "a failing credential_process keeps the current keys");

	std::error_code ignored;
	std::filesystem::remove_all(dir, ignored);
	return 0;
}
#endif

} // namespace

int main() {
	TestSchedule();
	TestStaticCopy();
#ifdef _WIN32
	std::cout << "SKIP: the engine checks need a POSIX shell" << std::endl;
	return failures == 0 ? 77 : 1;
#else
	auto engine = TestChainUnderLockDown();
	if (engine == 77) {
		return failures == 0 ? 77 : 1;
	}
	TestScheduledRefresh();
	if (failures == 0) {
		std::cout << "credential_refresh_test: all passed" << std::endl;
	}
	return failures == 0 ? 0 : 1;
#endif
}
