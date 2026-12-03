#pragma once

#include "duckdb.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "options.hpp"

#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace qod {

//! A secret the init SQL created with PROVIDER credential_chain and REFRESH 'auto': what it takes to
//! create it again. DuckDB refreshes such a secret by replaying its options through the provider, which
//! refuses to run once the node turned external access off (the lock-down at the end of the init SQL),
//! so its credentials would expire. qod-node keeps them fresh instead (CredentialRefresher).
struct ChainSecret {
	duckdb::Identifier name;
	duckdb::Identifier type;
	duckdb::vector<std::string> scope;
	//! The secret's refresh_info: the options of its CREATE SECRET, recorded once after the init SQL.
	duckdb::case_insensitive_map_t<duckdb::Value> options;
	//! The storage it lives in (temporary secrets only: "memory").
	std::string storage;
};

//! Every credential_chain secret of `db` that carries refresh_info, in temporary storage.
std::vector<ChainSecret> FindChainSecrets(duckdb::DatabaseInstance &db);

//! A refreshed secret as qod-node installs it: `fresh` without refresh_info, so neither httpfs nor
//! iceberg replays it through the provider; every other key, the scope and the redaction are kept.
duckdb::unique_ptr<const duckdb::BaseSecret> StaticCopy(const duckdb::KeyValueSecret &fresh);

//! Credentials are refreshed this long before they expire.
constexpr int64_t kRefreshBeforeExpiryMs = 15 * 60 * 1000;
//! A secret whose credentials name no expiry is refreshed this often.
constexpr int64_t kRefreshWithoutExpiryMs = 15 * 60 * 1000;
//! After a failed refresh, or when the source still hands out credentials due for a refresh, the
//! next try comes this much later.
constexpr int64_t kRefreshRetryMs = 60 * 1000;

//! When to refresh credentials next, at `now_ms`, given their expiry (epoch ms) when they name one.
int64_t NextRefreshMs(std::optional<int64_t> expiration_ms, int64_t now_ms);

//! Creates `secret` again and returns it: what the provider hands out now.
using ChainResolver = std::function<duckdb::unique_ptr<duckdb::KeyValueSecret>(const ChainSecret &secret)>;

//! Creates a secret again in a private in-memory database that keeps external access, so the
//! credential_chain provider (the AWS SDK's chain: environment, profile, credential_process, SSO,
//! container and instance credentials, STS) runs as it did for the init SQL. The database loads its
//! extensions from `extension_directory` under the node's extension policy, never installs one,
//! serves nothing and is closed again after each refresh.
ChainResolver PrivateDatabaseResolver(const ExtensionPolicy &policy, std::string extension_directory);

//! Keeps the credentials of `secrets` in `db` fresh: refreshes each one kRefreshBeforeExpiryMs before
//! it expires and installs the result as a static secret of the same name, type, scope and storage.
//! A failed refresh keeps the current secret and is logged and retried.
class CredentialRefresher {
public:
	CredentialRefresher(duckdb::DatabaseInstance &db, std::vector<ChainSecret> secrets, ChainResolver resolve,
	                    std::function<int64_t()> now_ms);
	~CredentialRefresher();
	CredentialRefresher(const CredentialRefresher &) = delete;
	CredentialRefresher &operator=(const CredentialRefresher &) = delete;

	//! Refreshes every secret that is due now. Returns how many it replaced.
	size_t RefreshDue();

	//! Runs RefreshDue now and then once a minute on a thread of its own, until destruction.
	void Start();

private:
	struct Tracked {
		ChainSecret secret;
		int64_t due_ms;
	};

	duckdb::DatabaseInstance &db;
	ChainResolver resolve;
	std::function<int64_t()> now_ms;
	std::vector<Tracked> tracked;

	std::mutex lock;
	std::condition_variable wake;
	bool stopping = false;
	std::thread worker;
};

} // namespace qod
