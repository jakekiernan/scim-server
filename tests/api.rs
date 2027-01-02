use std::net::SocketAddr;
use std::sync::Arc;

use reqwest::{Client, StatusCode};
use scim_server::auth::generate_token;
use scim_server::config::Config;
use scim_server::db::{self, tokens};
use scim_server::http::AppState;
use scim_server::scim::{GROUP_SCHEMA, PATCH_SCHEMA, USER_SCHEMA};
use serde_json::{json, Value};
use tokio::sync::Mutex;

static TEST_LOCK: Mutex<()> = Mutex::const_new(());

struct TestApp {
    base: String,
    token: String,
    client: Client,
    pool: sqlx::PgPool,
}

impl TestApp {
    async fn start() -> Self {
        Self::start_with_cursor_timeout(3_600).await
    }

    async fn start_with_cursor_timeout(cursor_timeout_secs: i64) -> Self {
        let database_url = std::env::var("DATABASE_URL").expect(
            "DATABASE_URL must be set for integration tests (postgres://scim:scim@localhost:5432/scim)",
        );
        let pool = db::connect(&database_url).await.expect("connect postgres");
        db::migrate(&pool).await.expect("migrate");
        sqlx::query("TRUNCATE group_members, groups, users, api_tokens CASCADE")
            .execute(&pool)
            .await
            .expect("truncate");

        let pepper = "integration-test-pepper-32chars!!".to_string();
        let issued = generate_token("integration", &pepper).expect("token");
        tokens::insert(&pool, &issued).await.expect("insert token");

        let config = Config {
            database_url,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            base_url: "http://localhost:8080".into(),
            token_pepper: pepper,
            bootstrap_token: None,
            max_page_size: 200,
            default_page_size: 100,
            max_body_bytes: 1_048_576,
            max_filter_len: 8_192,
            max_patch_ops: 100,
            max_string_len: 1_024,
            max_multivalue: 100,
            max_group_members: 10_000,
            max_start_index: 1_000_000,
            statement_timeout_ms: 5_000,
            request_timeout_secs: 30,
            cursor_timeout_secs,
        };
        let state = AppState {
            pool: pool.clone(),
            config: Arc::new(config),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, scim_server::app(state))
                .await
                .expect("serve");
        });

        Self {
            base: format!("http://{addr}"),
            token: issued.raw,
            client: Client::new(),
            pool,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> reqwest::Response {
        let mut request = self
            .client
            .request(method, self.url(path))
            .bearer_auth(&self.token)
            .header("Accept", "application/scim+json");
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/scim+json")
                .json(&body);
        }
        request.send().await.expect("request")
    }
}

fn sample_user(user_name: &str) -> Value {
    json!({
        "schemas": [USER_SCHEMA],
        "userName": user_name,
        "externalId": format!("ext-{user_name}"),
        "name": { "givenName": "Ada", "familyName": "Lovelace" },
        "displayName": "Ada Lovelace",
        "emails": [{ "value": user_name, "type": "work", "primary": true }],
        "active": true
    })
}

#[tokio::test]
async fn health_and_auth() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;

    let health = app.client.get(app.url("/healthz")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let unauth = app
        .client
        .get(app.url("/scim/v2/Users"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    let body: Value = unauth.json().await.unwrap();
    assert_eq!(body["status"], "401");
    assert_eq!(
        body["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:Error"
    );
}

#[tokio::test]
async fn discovery_endpoints() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;

    let spc = app
        .send(reqwest::Method::GET, "/scim/v2/ServiceProviderConfig", None)
        .await;
    assert_eq!(spc.status(), StatusCode::OK);
    assert_eq!(
        spc.headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/scim+json")
    );
    let body: Value = spc.json().await.unwrap();
    assert_eq!(body["patch"]["supported"], true);
    assert_eq!(body["filter"]["supported"], true);
    assert_eq!(body["bulk"]["supported"], false);
    assert_eq!(body["pagination"]["cursor"], true);
    assert_eq!(body["pagination"]["index"], true);
    assert_eq!(body["pagination"]["defaultPaginationMethod"], "index");

    let schemas = app
        .send(reqwest::Method::GET, "/scim/v2/Schemas", None)
        .await;
    let body: Value = schemas.json().await.unwrap();
    assert_eq!(body["totalResults"], 3);

    let types = app
        .send(reqwest::Method::GET, "/scim/v2/ResourceTypes", None)
        .await;
    let body: Value = types.json().await.unwrap();
    assert_eq!(body["totalResults"], 2);
}

#[tokio::test]
async fn user_crud_filter_patch_and_etags() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;

    let created = app
        .send(
            reqwest::Method::POST,
            "/scim/v2/Users",
            Some(sample_user("ada.lovelace@example.test")),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    assert!(created.headers().get("location").is_some());
    let etag = created
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let user: Value = created.json().await.unwrap();
    let id = user["id"].as_str().unwrap().to_string();
    assert_eq!(user["userName"], "ada.lovelace@example.test");
    assert!(user.get("password").is_none());
    assert_eq!(user["meta"]["version"], etag);

    let duplicate = app
        .send(
            reqwest::Method::POST,
            "/scim/v2/Users",
            Some(sample_user("ADA.LOVELACE@example.test")),
        )
        .await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    let body: Value = duplicate.json().await.unwrap();
    assert_eq!(body["scimType"], "uniqueness");

    let filtered = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Users?filter=userName%20eq%20%22ada.lovelace@example.test%22",
            None,
        )
        .await;
    let body: Value = filtered.json().await.unwrap();
    assert_eq!(body["totalResults"], 1);

    let case_filter = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Users?filter=userName%20eq%20%22ADA.LOVELACE@EXAMPLE.TEST%22",
            None,
        )
        .await;
    let body: Value = case_filter.json().await.unwrap();
    assert_eq!(body["totalResults"], 1);

    let contains = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Users?filter=displayName%20co%20%22Love%22",
            None,
        )
        .await;
    let body: Value = contains.json().await.unwrap();
    assert_eq!(body["totalResults"], 1);

    let starts = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Users?filter=userName%20sw%20%22ada%22",
            None,
        )
        .await;
    let body: Value = starts.json().await.unwrap();
    assert_eq!(body["totalResults"], 1);

    let present = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Users?filter=title%20pr",
            None,
        )
        .await;
    let body: Value = present.json().await.unwrap();
    assert_eq!(body["totalResults"], 0);

    let and_or = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Users?filter=active%20eq%20true%20and%20userName%20sw%20%22ada%22",
            None,
        )
        .await;
    let body: Value = and_or.json().await.unwrap();
    assert_eq!(body["totalResults"], 1);

    let not_modified = app
        .client
        .get(app.url(&format!("/scim/v2/Users/{id}")))
        .bearer_auth(&app.token)
        .header("If-None-Match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);

    let stale = app
        .client
        .patch(app.url(&format!("/scim/v2/Users/{id}")))
        .bearer_auth(&app.token)
        .header("If-Match", "W/\"99\"")
        .header("Content-Type", "application/scim+json")
        .json(&json!({
            "schemas": [PATCH_SCHEMA],
            "Operations": [{ "op": "replace", "path": "title", "value": "Mathematician" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);

    let okta_patch = app
        .send(
            reqwest::Method::PATCH,
            &format!("/scim/v2/Users/{id}"),
            Some(json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [{ "op": "replace", "value": { "active": false } }]
            })),
        )
        .await;
    assert_eq!(okta_patch.status(), StatusCode::OK);
    let patched: Value = okta_patch.json().await.unwrap();
    assert_eq!(patched["active"], false);

    let still_there = app
        .send(reqwest::Method::GET, &format!("/scim/v2/Users/{id}"), None)
        .await;
    assert_eq!(still_there.status(), StatusCode::OK);
    let body: Value = still_there.json().await.unwrap();
    assert_eq!(body["active"], false);

    let entra_patch = app
        .send(
            reqwest::Method::PATCH,
            &format!("/scim/v2/Users/{id}"),
            Some(json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [{ "op": "Replace", "path": "active", "value": "True" }]
            })),
        )
        .await;
    let body: Value = entra_patch.json().await.unwrap();
    assert_eq!(body["active"], true);

    let replaced = app
        .send(
            reqwest::Method::PUT,
            &format!("/scim/v2/Users/{id}"),
            Some(json!({
                "schemas": [USER_SCHEMA],
                "userName": "ada.lovelace@example.test",
                "displayName": "Ada King",
                "active": true
            })),
        )
        .await;
    assert_eq!(replaced.status(), StatusCode::OK);
    let body: Value = replaced.json().await.unwrap();
    assert_eq!(body["displayName"], "Ada King");

    let deleted = app
        .send(
            reqwest::Method::DELETE,
            &format!("/scim/v2/Users/{id}"),
            None,
        )
        .await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);

    let missing = app
        .send(reqwest::Method::GET, &format!("/scim/v2/Users/{id}"), None)
        .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn pagination_and_sorting() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;

    for name in ["cara@example.test", "ada@example.test", "bea@example.test"] {
        let response = app
            .send(
                reqwest::Method::POST,
                "/scim/v2/Users",
                Some(sample_user(name)),
            )
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let page = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Users?startIndex=2&count=1&sortBy=userName&sortOrder=ascending",
            None,
        )
        .await;
    let body: Value = page.json().await.unwrap();
    assert_eq!(body["totalResults"], 3);
    assert_eq!(body["itemsPerPage"], 1);
    assert_eq!(body["startIndex"], 2);
    assert_eq!(body["Resources"][0]["userName"], "bea@example.test");
    assert!(body.get("nextCursor").is_none());
}

async fn create_users(app: &TestApp, names: &[&str]) {
    for name in names {
        let response = app
            .send(
                reqwest::Method::POST,
                "/scim/v2/Users",
                Some(sample_user(name)),
            )
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }
}

async fn list_users_cursor(app: &TestApp, cursor: &str, count: &str) -> Value {
    let response = app
        .client
        .get(app.url("/scim/v2/Users"))
        .bearer_auth(&app.token)
        .query(&[
            ("cursor", cursor),
            ("count", count),
            ("sortBy", "userName"),
            ("sortOrder", "ascending"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

#[tokio::test]
async fn cursor_forward_and_backward() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;
    create_users(
        &app,
        &[
            "ada@example.test",
            "bea@example.test",
            "cara@example.test",
            "dee@example.test",
            "eve@example.test",
        ],
    )
    .await;

    let first = list_users_cursor(&app, "", "2").await;
    assert_eq!(first["totalResults"], 5);
    assert_eq!(first["itemsPerPage"], 2);
    assert!(first.get("startIndex").is_none());
    assert!(first.get("previousCursor").is_none());
    assert_eq!(first["Resources"][0]["userName"], "ada@example.test");
    assert_eq!(first["Resources"][1]["userName"], "bea@example.test");
    let next = first["nextCursor"].as_str().unwrap().to_string();

    let second = list_users_cursor(&app, &next, "2").await;
    assert_eq!(second["Resources"][0]["userName"], "cara@example.test");
    assert_eq!(second["Resources"][1]["userName"], "dee@example.test");
    assert!(second["previousCursor"].as_str().is_some());
    let prev = second["previousCursor"].as_str().unwrap().to_string();
    let next2 = second["nextCursor"].as_str().unwrap().to_string();

    let last = list_users_cursor(&app, &next2, "2").await;
    assert_eq!(last["Resources"][0]["userName"], "eve@example.test");
    assert_eq!(last["itemsPerPage"], 1);
    assert!(last.get("nextCursor").is_none());
    assert!(last["previousCursor"].as_str().is_some());

    let back = list_users_cursor(&app, &prev, "2").await;
    assert_eq!(back["Resources"][0]["userName"], "ada@example.test");
    assert_eq!(back["Resources"][1]["userName"], "bea@example.test");
    assert!(back.get("previousCursor").is_none());
    assert!(back["nextCursor"].as_str().is_some());
}

#[tokio::test]
async fn cursor_stable_across_inserts() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;
    create_users(
        &app,
        &["ada@example.test", "cara@example.test", "eve@example.test"],
    )
    .await;

    let first = list_users_cursor(&app, "", "2").await;
    assert_eq!(first["Resources"][0]["userName"], "ada@example.test");
    assert_eq!(first["Resources"][1]["userName"], "cara@example.test");
    let next = first["nextCursor"].as_str().unwrap().to_string();

    create_users(&app, &["bea@example.test", "dee@example.test"]).await;

    let second = list_users_cursor(&app, &next, "2").await;
    let names: Vec<&str> = second["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["userName"].as_str().unwrap())
        .collect();
    assert!(!names.contains(&"ada@example.test"));
    assert!(!names.contains(&"cara@example.test"));
    assert!(names.contains(&"eve@example.test"));
    assert_eq!(names, vec!["dee@example.test", "eve@example.test"]);
}

#[tokio::test]
async fn cursor_groups_forward() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;
    for name in ["Alpha", "Bravo", "Charlie"] {
        let response = app
            .send(
                reqwest::Method::POST,
                "/scim/v2/Groups",
                Some(json!({
                    "schemas": [GROUP_SCHEMA],
                    "displayName": name
                })),
            )
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let first = app
        .client
        .get(app.url("/scim/v2/Groups"))
        .bearer_auth(&app.token)
        .query(&[("cursor", ""), ("count", "2")])
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let body: Value = first.json().await.unwrap();
    assert_eq!(body["Resources"][0]["displayName"], "Alpha");
    assert_eq!(body["Resources"][1]["displayName"], "Bravo");
    let next = body["nextCursor"].as_str().unwrap().to_string();

    let second = app
        .client
        .get(app.url("/scim/v2/Groups"))
        .bearer_auth(&app.token)
        .query(&[("cursor", next.as_str()), ("count", "2")])
        .send()
        .await
        .unwrap();
    let body: Value = second.json().await.unwrap();
    assert_eq!(body["Resources"][0]["displayName"], "Charlie");
    assert!(body.get("nextCursor").is_none());
    assert!(body["previousCursor"].as_str().is_some());
}

#[tokio::test]
async fn malformed_cursor_rejected() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;
    create_users(&app, &["ada@example.test", "bea@example.test"]).await;

    let garbage = app
        .client
        .get(app.url("/scim/v2/Users"))
        .bearer_auth(&app.token)
        .query(&[("cursor", "not-a-valid-cursor"), ("count", "1")])
        .send()
        .await
        .unwrap();
    assert_eq!(garbage.status(), StatusCode::BAD_REQUEST);
    let body: Value = garbage.json().await.unwrap();
    assert_eq!(body["scimType"], "invalidCursor");
    assert_eq!(body["status"], "400");

    let first = list_users_cursor(&app, "", "1").await;
    let mut tampered = first["nextCursor"].as_str().unwrap().to_string();
    tampered.replace_range(0..1, if tampered.starts_with('A') { "B" } else { "A" });
    let forged = app
        .client
        .get(app.url("/scim/v2/Users"))
        .bearer_auth(&app.token)
        .query(&[
            ("cursor", tampered.as_str()),
            ("count", "1"),
            ("sortBy", "userName"),
            ("sortOrder", "ascending"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), StatusCode::BAD_REQUEST);
    let body: Value = forged.json().await.unwrap();
    assert_eq!(body["scimType"], "invalidCursor");

    let mismatch = app
        .client
        .get(app.url("/scim/v2/Users"))
        .bearer_auth(&app.token)
        .query(&[
            ("cursor", first["nextCursor"].as_str().unwrap()),
            ("count", "2"),
            ("sortBy", "userName"),
            ("sortOrder", "ascending"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
    let body: Value = mismatch.json().await.unwrap();
    assert_eq!(body["scimType"], "invalidCount");
}

#[tokio::test]
async fn expired_cursor_rejected() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start_with_cursor_timeout(1).await;
    create_users(&app, &["ada@example.test", "bea@example.test"]).await;
    let first = list_users_cursor(&app, "", "1").await;
    let next = first["nextCursor"].as_str().unwrap().to_string();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let expired = app
        .client
        .get(app.url("/scim/v2/Users"))
        .bearer_auth(&app.token)
        .query(&[
            ("cursor", next.as_str()),
            ("count", "1"),
            ("sortBy", "userName"),
            ("sortOrder", "ascending"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(expired.status(), StatusCode::BAD_REQUEST);
    let body: Value = expired.json().await.unwrap();
    assert_eq!(body["scimType"], "expiredCursor");
}

#[tokio::test]
async fn groups_membership_and_entra_remove() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;

    let user_a = app
        .send(
            reqwest::Method::POST,
            "/scim/v2/Users",
            Some(sample_user("grace.hopper@example.test")),
        )
        .await
        .json::<Value>()
        .await
        .unwrap();
    let user_b = app
        .send(
            reqwest::Method::POST,
            "/scim/v2/Users",
            Some(sample_user("alan.turing@example.test")),
        )
        .await
        .json::<Value>()
        .await
        .unwrap();
    let id_a = user_a["id"].as_str().unwrap().to_string();
    let id_b = user_b["id"].as_str().unwrap().to_string();

    let created = app
        .send(
            reqwest::Method::POST,
            "/scim/v2/Groups",
            Some(json!({
                "schemas": [
                    GROUP_SCHEMA,
                    "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group"
                ],
                "displayName": "Engineering",
                "members": [{ "value": id_a }, { "value": id_b }]
            })),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let group: Value = created.json().await.unwrap();
    let group_id = group["id"].as_str().unwrap().to_string();
    assert_eq!(group["members"].as_array().unwrap().len(), 2);

    let entra_remove = app
        .send(
            reqwest::Method::PATCH,
            &format!("/scim/v2/Groups/{group_id}"),
            Some(json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [{
                    "op": "Remove",
                    "path": "members",
                    "value": [{ "value": id_a }]
                }]
            })),
        )
        .await;
    assert_eq!(entra_remove.status(), StatusCode::OK);
    let group: Value = entra_remove.json().await.unwrap();
    let members = group["members"].as_array().unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0]["value"], id_b);

    let okta_remove = app
        .send(
            reqwest::Method::PATCH,
            &format!("/scim/v2/Groups/{group_id}"),
            Some(json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [{
                    "op": "remove",
                    "path": format!("members[value eq \"{id_b}\"]")
                }]
            })),
        )
        .await;
    let group: Value = okta_remove.json().await.unwrap();
    assert_eq!(group["members"].as_array().unwrap().len(), 0);

    let add = app
        .send(
            reqwest::Method::PATCH,
            &format!("/scim/v2/Groups/{group_id}"),
            Some(json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [{
                    "op": "add",
                    "path": "members",
                    "value": [{ "value": id_a, "display": "Grace Hopper" }]
                }]
            })),
        )
        .await;
    let group: Value = add.json().await.unwrap();
    assert_eq!(group["members"].as_array().unwrap().len(), 1);

    let sparse = app
        .send(
            reqwest::Method::GET,
            &format!("/scim/v2/Groups/{group_id}?excludedAttributes=members"),
            None,
        )
        .await;
    let group: Value = sparse.json().await.unwrap();
    assert!(group.get("members").is_none());

    let filtered = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Groups?filter=displayName%20eq%20%22Engineering%22",
            None,
        )
        .await;
    let body: Value = filtered.json().await.unwrap();
    assert_eq!(body["totalResults"], 1);

    let user = app
        .send(
            reqwest::Method::GET,
            &format!("/scim/v2/Users/{id_a}"),
            None,
        )
        .await
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(user["groups"][0]["display"], "Engineering");
}

#[tokio::test]
async fn revoked_token_is_rejected() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;
    let record = tokens::find_by_hash(
        &app.pool,
        &scim_server::auth::hash_token(&app.token, "integration-test-pepper-32chars!!").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    tokens::revoke(&app.pool, record.id).await.unwrap();

    let response = app.send(reqwest::Method::GET, "/scim/v2/Users", None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn invalid_filter_returns_scim_error() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;
    let response = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Users?filter=password%20eq%20%22nope%22",
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["scimType"], "invalidFilter");
}

#[tokio::test]
async fn security_and_negative_cases() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;

    let wrong = app
        .client
        .get(app.url("/scim/v2/Users"))
        .bearer_auth("scim_this_token_is_not_the_real_one_000000")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        wrong
            .headers()
            .get("www-authenticate")
            .and_then(|value| value.to_str().ok()),
        Some("Bearer realm=\"scim\"")
    );

    let created = app
        .send(
            reqwest::Method::POST,
            "/scim/v2/Users",
            Some(json!({
                "schemas": [USER_SCHEMA],
                "userName": "password.user@example.test",
                "password": "OktaPlaceholder1!",
                "active": true
            })),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_eq!(
        created
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        created
            .headers()
            .get("x-content-type-options")
            .and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );
    let user: Value = created.json().await.unwrap();
    assert!(user.get("password").is_none());
    let id = user["id"].as_str().unwrap().to_string();

    let malformed = app
        .client
        .post(app.url("/scim/v2/Users"))
        .bearer_auth(&app.token)
        .header("Content-Type", "application/scim+json")
        .body("{bad")
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        malformed
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/scim+json")
    );
    let body: Value = malformed.json().await.unwrap();
    assert_eq!(body["scimType"], "invalidSyntax");

    let too_large = app
        .client
        .post(app.url("/scim/v2/Users"))
        .bearer_auth(&app.token)
        .header("Content-Type", "application/scim+json")
        .body("x".repeat(1_048_577))
        .send()
        .await
        .unwrap();
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = too_large.json().await.unwrap();
    assert_eq!(body["status"], "413");

    let enterprise = app
        .send(
            reqwest::Method::PATCH,
            &format!("/scim/v2/Users/{id}"),
            Some(json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [{
                    "op": "replace",
                    "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department",
                    "value": "Research"
                }]
            })),
        )
        .await;
    assert_eq!(enterprise.status(), StatusCode::OK);
    let body: Value = enterprise.json().await.unwrap();
    assert_eq!(
        body["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"]["department"],
        "Research"
    );
    assert!(body.get("department").is_none());

    let like_injection = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Users?filter=userName%20co%20%22%25%22",
            None,
        )
        .await;
    let body: Value = like_injection.json().await.unwrap();
    assert_eq!(body["totalResults"], 0);

    let missing = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Users/00000000-0000-0000-0000-000000000000",
            None,
        )
        .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let unknown = app.send(reqwest::Method::GET, "/scim/v2/Bulk", None).await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    let body: Value = unknown.json().await.unwrap();
    assert_eq!(body["status"], "404");
}

#[tokio::test]
async fn attribute_names_are_case_insensitive() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;

    let created = app
        .send(
            reqwest::Method::POST,
            "/scim/v2/Users",
            Some(json!({
                "Schemas": [USER_SCHEMA],
                "Username": "case.user@example.test",
                "Name": { "GivenName": "Ada", "FamilyName": "Lovelace" },
                "Emails": [{ "Value": "case.user@example.test", "Type": "work", "Primary": true }]
            })),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let user: Value = created.json().await.unwrap();
    let id = user["id"].as_str().unwrap().to_string();
    assert_eq!(user["userName"], "case.user@example.test");
    assert_eq!(user["name"]["givenName"], "Ada");
    assert_eq!(user["emails"][0]["value"], "case.user@example.test");

    let filtered = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Users?filter=name.givenName%20eq%20%22Ada%22",
            None,
        )
        .await;
    let body: Value = filtered.json().await.unwrap();
    assert_eq!(body["totalResults"], 1);

    let patched = app
        .send(
            reqwest::Method::PATCH,
            &format!("/scim/v2/Users/{id}"),
            Some(json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [{ "op": "replace", "path": "name.GivenName", "value": "Augusta" }]
            })),
        )
        .await;
    assert_eq!(patched.status(), StatusCode::OK);
    let body: Value = patched.json().await.unwrap();
    assert_eq!(body["name"]["givenName"], "Augusta");
    assert!(body["name"].get("GivenName").is_none());

    let renamed = app
        .send(
            reqwest::Method::GET,
            "/scim/v2/Users?filter=name.givenName%20eq%20%22Augusta%22",
            None,
        )
        .await;
    let body: Value = renamed.json().await.unwrap();
    assert_eq!(body["totalResults"], 1);
}

async fn create_user(app: &TestApp, name: &str) -> String {
    let response = app
        .send(
            reqwest::Method::POST,
            "/scim/v2/Users",
            Some(sample_user(name)),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let user: Value = response.json().await.unwrap();
    user["id"].as_str().unwrap().to_string()
}

async fn create_group(app: &TestApp, name: &str, members: &[&str]) -> Value {
    let members: Vec<Value> = members.iter().map(|id| json!({ "value": id })).collect();
    let response = app
        .send(
            reqwest::Method::POST,
            "/scim/v2/Groups",
            Some(json!({
                "schemas": [GROUP_SCHEMA],
                "displayName": name,
                "members": members
            })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    response.json().await.unwrap()
}

fn add_member(id: &str) -> Value {
    json!({
        "schemas": [PATCH_SCHEMA],
        "Operations": [{ "op": "add", "path": "members", "value": [{ "value": id }] }]
    })
}

#[tokio::test]
async fn concurrent_member_adds_all_apply() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;
    let group = create_group(&app, "Everyone", &[]).await;
    let path = format!("/scim/v2/Groups/{}", group["id"].as_str().unwrap());

    let mut requests = Vec::new();
    for index in 0..12 {
        let user = create_user(&app, &format!("user{index}@example.test")).await;
        requests.push(tokio::spawn(
            app.client
                .patch(app.url(&path))
                .bearer_auth(&app.token)
                .header("Content-Type", "application/scim+json")
                .json(&add_member(&user))
                .send(),
        ));
    }
    for request in requests {
        let response = request.await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    let group: Value = app
        .send(reqwest::Method::GET, &path, None)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(group["members"].as_array().unwrap().len(), 12);

    let stale = app
        .client
        .patch(app.url(&path))
        .bearer_auth(&app.token)
        .header("If-Match", "W/\"1\"")
        .header("Content-Type", "application/scim+json")
        .json(&add_member("00000000-0000-0000-0000-000000000000"))
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn member_change_leaves_other_rows_alone() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;
    let kept = create_user(&app, "kept@example.test").await;
    let added = create_user(&app, "added@example.test").await;
    let group = create_group(&app, "Stable", &[&kept]).await;
    let path = format!("/scim/v2/Groups/{}", group["id"].as_str().unwrap());

    let row = "SELECT xmin::text FROM group_members WHERE member_id::text = $1";
    let before: String = sqlx::query_scalar(row)
        .bind(&kept)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    let patched = app
        .send(reqwest::Method::PATCH, &path, Some(add_member(&added)))
        .await;
    assert_eq!(patched.status(), StatusCode::OK);
    let after: String = sqlx::query_scalar(row)
        .bind(&kept)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(before, after);

    let missing = app
        .send(
            reqwest::Method::PATCH,
            &path,
            Some(add_member("00000000-0000-0000-0000-000000000000")),
        )
        .await;
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn deleting_a_member_changes_the_group_version() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;
    let user = create_user(&app, "leaver@example.test").await;
    let child = create_group(&app, "Child", &[]).await;
    let child_id = child["id"].as_str().unwrap();
    let parent = create_group(&app, "Parent", &[&user, child_id]).await;
    let path = format!("/scim/v2/Groups/{}", parent["id"].as_str().unwrap());

    let mut version = parent["meta"]["version"].clone();
    for (resource, left) in [
        (format!("/scim/v2/Users/{user}"), 1),
        (format!("/scim/v2/Groups/{child_id}"), 0),
    ] {
        let deleted = app.send(reqwest::Method::DELETE, &resource, None).await;
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
        let current: Value = app
            .send(reqwest::Method::GET, &path, None)
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(current["members"].as_array().map_or(0, Vec::len), left);
        assert_ne!(current["meta"]["version"], version);
        version = current["meta"]["version"].clone();
    }
}

#[tokio::test]
async fn nested_group_cycle_is_rejected() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;
    let inner = create_group(&app, "Inner", &[]).await;
    let inner_id = inner["id"].as_str().unwrap();
    let outer = create_group(&app, "Outer", &[inner_id]).await;
    let outer_id = outer["id"].as_str().unwrap();

    for member in [outer_id, inner_id] {
        let response = app
            .send(
                reqwest::Method::PATCH,
                &format!("/scim/v2/Groups/{inner_id}"),
                Some(add_member(member)),
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn token_limits_are_enforced() {
    let _guard = TEST_LOCK.lock().await;
    let app = TestApp::start().await;
    let pepper = "integration-test-pepper-32chars!!";
    let now = time::OffsetDateTime::now_utc();

    let mut reader = generate_token("reader", pepper).unwrap();
    reader.read_only = true;
    reader.expires_at = Some(now + time::Duration::hours(1));
    tokens::insert(&app.pool, &reader).await.unwrap();
    let mut expired = generate_token("expired", pepper).unwrap();
    expired.expires_at = Some(now - time::Duration::hours(1));
    tokens::insert(&app.pool, &expired).await.unwrap();

    let list = |token: &str| app.client.get(app.url("/scim/v2/Users")).bearer_auth(token);
    let allowed = list(&reader.raw).send().await.unwrap();
    assert_eq!(allowed.status(), StatusCode::OK);
    let refused = list(&expired.raw).send().await.unwrap();
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

    let write = app
        .client
        .post(app.url("/scim/v2/Users"))
        .bearer_auth(&reader.raw)
        .header("Content-Type", "application/scim+json")
        .json(&sample_user("blocked@example.test"))
        .send()
        .await
        .unwrap();
    assert_eq!(write.status(), StatusCode::FORBIDDEN);
    let body: Value = write.json().await.unwrap();
    assert_eq!(body["status"], "403");
}
