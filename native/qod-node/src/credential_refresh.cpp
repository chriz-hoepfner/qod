#include "credential_refresh.hpp"

#include "init_runner.hpp"
#include "node_config.hpp"

#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <stdexcept>

namespace qod {
namespace {

using namespace duckdb;

constexpr const char *kChainProvider = "credential_chain";
constexpr const char *kRefreshInfo = "refresh_info";
constexpr const char *kExpiration = "expiration_epoch_ms";

std::optional<int64_t> ExpirationMs(const KeyValueSecret &secret) {
	Value expiration;
	if (!secret.TryGetValue(kExpiration, expiration) || expiration.IsNull()) {
		return std::nullopt;
	}
	return expiration.GetValue<int64_t>();
}

//! The value of `key`, "" when the secret has none: compared, never logged.
std::string Text(const KeyValueSecret &secret, const char *key) {
	Value value;
	return secret.TryGetValue(key, value) && !value.IsNull() ? value.ToString() : std::string();
}

bool SameCredentials(const KeyValueSecret &a, const KeyValueSecret &b) {
	for (auto key : {"key_id", "secret", "session_token", kExpiration}) {
		if (Text(a, key) != Text(b, key)) {
			return false;
		}
	}
	return true;
}

std::string Instant(int64_t epoch_ms) {
	return Timestamp::ToString(Timestamp::FromEpochMs(epoch_ms)) + " UTC";
}

//! The secret `name` of `db` in `storage`, as a copy; nullptr when it is gone.
unique_ptr<KeyValueSecret> Current(DatabaseInstance &db, const ChainSecret &secret) {
	Connection con(db);
	unique_ptr<KeyValueSecret> copy;
	con.context->RunFunctionInTransaction([&] {
		auto entry = SecretManager::Get(*con.context)
		                 .GetSecretByName(CatalogTransaction::GetSystemCatalogTransaction(*con.context),
		                                  secret.name.GetIdentifierName(), secret.storage);
		if (entry) {
			copy = make_uniq<KeyValueSecret>(entry->secret->Cast<KeyValueSecret>());
		}
	});
	return copy;
}

void Install(DatabaseInstance &db, const ChainSecret &secret, unique_ptr<const BaseSecret> replacement) {
	Connection con(db);
	con.context->RunFunctionInTransaction([&] {
		SecretManager::Get(*con.context)
		    .RegisterSecret(CatalogTransaction::GetSystemCatalogTransaction(*con.context), std::move(replacement),
		                    OnCreateConflict::REPLACE_ON_CONFLICT, SecretPersistType::TEMPORARY, secret.storage);
	});
}

unique_ptr<KeyValueSecret> ResolveInPrivateDatabase(const ChainSecret &secret, const ExtensionPolicy &policy,
                                                    const std::string &extension_directory) {
	DBConfig config;
	ApplyExtensionPolicy(config, policy);
	config.SetOptionByName("autoinstall_known_extensions", Value::BOOLEAN(false));
	config.SetOptionByName("threads", Value::BIGINT(1));
	if (!extension_directory.empty()) {
		config.SetOptionByName("extension_directory", Value(extension_directory));
	}
	DuckDB private_db(nullptr, &config);
	Connection con(private_db);
	if (StringUtil::Lower(secret.type.GetIdentifierName()) != "aws") {
		RunStrict(con, "LOAD httpfs", "loading httpfs");
	}
	RunStrict(con, "LOAD aws", "loading aws");

	CreateSecretInput input;
	input.type = secret.type;
	input.provider = Identifier(kChainProvider);
	input.storage_type = Identifier(SecretManager::TEMPORARY_STORAGE_NAME);
	input.name = secret.name;
	input.scope = secret.scope;
	input.options = secret.options;
	input.on_conflict = OnCreateConflict::REPLACE_ON_CONFLICT;
	input.persist_type = SecretPersistType::TEMPORARY;
	unique_ptr<KeyValueSecret> fresh;
	con.context->RunFunctionInTransaction([&] {
		auto entry = SecretManager::Get(*con.context).CreateSecret(*con.context, input);
		fresh = make_uniq<KeyValueSecret>(entry->secret->Cast<KeyValueSecret>());
	});
	return fresh;
}

} // namespace

std::vector<ChainSecret> FindChainSecrets(DatabaseInstance &db) {
	std::vector<ChainSecret> found;
	Connection con(db);
	con.context->RunFunctionInTransaction([&] {
		auto &manager = SecretManager::Get(*con.context);
		for (auto &entry : manager.AllSecrets(CatalogTransaction::GetSystemCatalogTransaction(*con.context))) {
			auto secret = dynamic_cast<const KeyValueSecret *>(entry.secret.get());
			if (!secret || StringUtil::Lower(secret->GetProvider().GetIdentifierName()) != kChainProvider) {
				continue;
			}
			Value refresh_info;
			if (!secret->TryGetValue(kRefreshInfo, refresh_info) || refresh_info.IsNull() ||
			    refresh_info.type().id() != LogicalTypeId::STRUCT) {
				continue;
			}
			auto &name = secret->GetName().GetIdentifierName();
			if (entry.persist_type != SecretPersistType::TEMPORARY) {
				std::cerr << "[qod-node] secret '" << name
				          << "' is persistent: its credentials are not refreshed, create it TEMPORARY" << std::endl;
				continue;
			}
			ChainSecret chain;
			chain.name = secret->GetName();
			chain.type = secret->GetType();
			chain.scope = secret->GetScope();
			chain.storage = entry.storage_mode;
			auto &children = StructValue::GetChildren(refresh_info);
			for (idx_t i = 0; i < children.size(); i++) {
				auto &key = StructType::GetChildName(refresh_info.type(), i);
				chain.options[key.GetIdentifierName()] = children[i];
			}
			found.push_back(std::move(chain));
		}
	});
	return found;
}

unique_ptr<const BaseSecret> StaticCopy(const KeyValueSecret &fresh) {
	auto copy = make_uniq<KeyValueSecret>(fresh);
	copy->secret_map.erase(kRefreshInfo);
	return std::move(copy);
}

int64_t NextRefreshMs(std::optional<int64_t> expiration_ms, int64_t now_ms) {
	auto due = expiration_ms ? *expiration_ms - kRefreshBeforeExpiryMs : now_ms + kRefreshWithoutExpiryMs;
	return std::max(due, now_ms + kRefreshRetryMs);
}

ChainResolver PrivateDatabaseResolver(const ExtensionPolicy &policy, std::string extension_directory) {
	return [policy, extension_directory](const ChainSecret &secret) {
		return ResolveInPrivateDatabase(secret, policy, extension_directory);
	};
}

CredentialRefresher::CredentialRefresher(DatabaseInstance &db, std::vector<ChainSecret> secrets, ChainResolver resolve,
                                         std::function<int64_t()> now_ms)
    : db(db), resolve(std::move(resolve)), now_ms(std::move(now_ms)) {
	auto now = this->now_ms();
	for (auto &secret : secrets) {
		auto current = Current(db, secret);
		auto expiration = current ? ExpirationMs(*current) : std::nullopt;
		auto due = expiration ? std::max(*expiration - kRefreshBeforeExpiryMs, now) : now + kRefreshWithoutExpiryMs;
		tracked.push_back(Tracked {std::move(secret), due});
	}
}

CredentialRefresher::~CredentialRefresher() {
	{
		std::lock_guard<std::mutex> guard(lock);
		stopping = true;
	}
	wake.notify_all();
	if (worker.joinable()) {
		worker.join();
	}
}

size_t CredentialRefresher::RefreshDue() {
	size_t replaced = 0;
	for (auto &entry : tracked) {
		auto now = now_ms();
		if (now < entry.due_ms) {
			continue;
		}
		auto &name = entry.secret.name.GetIdentifierName();
		try {
			auto fresh = resolve(entry.secret);
			if (!fresh || Text(*fresh, "key_id").empty()) {
				throw std::runtime_error("the credential chain handed out no credentials");
			}
			auto expiration = ExpirationMs(*fresh);
			auto current = Current(db, entry.secret);
			if (!current || !SameCredentials(*current, *fresh)) {
				Install(db, entry.secret, StaticCopy(*fresh));
				replaced++;
				std::cerr << "[qod-node] refreshed the credentials of secret '" << name << "'"
				          << (expiration ? ", valid until " + Instant(*expiration) : std::string()) << std::endl;
			}
			entry.due_ms = NextRefreshMs(expiration, now);
		} catch (std::exception &error) {
			entry.due_ms = now + kRefreshRetryMs;
			std::cerr << "[qod-node] cannot refresh the credentials of secret '" << name
			          << "', keeping the current ones: " << ErrorData(error).RawMessage() << std::endl;
		}
	}
	return replaced;
}

void CredentialRefresher::Start() {
	worker = std::thread([this] {
		std::unique_lock<std::mutex> guard(lock);
		while (!stopping) {
			guard.unlock();
			RefreshDue();
			guard.lock();
			wake.wait_for(guard, std::chrono::milliseconds(kRefreshRetryMs), [this] { return stopping; });
		}
	});
}

} // namespace qod
