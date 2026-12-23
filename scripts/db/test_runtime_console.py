"""Browser acceptance test against the disposable PostgreSQL-backed runtime."""

import os

def check_console():
    from playwright.sync_api import expect, sync_playwright

    root = os.environ["SMOKE_HTTP"]
    with sync_playwright() as playwright:
        with playwright.chromium.launch(executable_path=os.getenv("CONSOLE_CHROMIUM_PATH")) as browser:
            page = browser.new_page()
            response = page.goto(root + "/console", wait_until="networkidle")
            assert response is not None and response.ok
            policy = response.headers["content-security-policy"]
            assert "frame-ancestors 'none'" in policy and "form-action 'none'" in policy
            assert response.headers["cache-control"] == "no-store"
            status = page.get_by_role("status")

            def click(label, message):
                page.get_by_role("button", name=label, exact=True).click()
                expect(status).to_have_text(message)

            def use_key(variable):
                page.get_by_label("API key").fill(os.environ[variable])

            expect(status).to_have_text("No record loaded.")
            click("Check usage", "Enter a valid tenant API key.")
            page.get_by_label("Feature").fill("smoke")
            page.get_by_label("Record ID").fill("browser-job")
            page.get_by_label("API key").fill("invalid-test-key")
            click("Load record", "Authentication failed. Check your API key.")
            use_key("CONSOLE_OPERATOR_KEY")
            click("Load record", "No matching record or enabled feature.")
            page.get_by_label("Idempotency key").fill("browser-create")
            payload = page.get_by_label("Payload (JSON)")
            payload.fill('{"note":"<b>literal text</b>"}')
            click("Create", "Record created.")
            assert page.locator("#result b").count() == 0
            expect(page.get_by_label("Expected version")).to_have_value("1")
            click("Create", "Existing record returned. No extra usage was charged.")
            payload.fill('{"note":"updated"}')
            click("Update", "Record updated.")
            expect(page.get_by_label("Expected version")).to_have_value("2")
            page.get_by_label("Expected version").fill("1")
            click("Update", "Conflict. Reload the record or check the idempotency key.")
            page.once("dialog", lambda dialog: dialog.accept())
            click("Delete", "Conflict. Reload the record or check the idempotency key.")
            click("Load record", "Record loaded.")
            expect(payload).to_have_value('{"note":"updated"}')
            expect(page.get_by_label("Expected version")).to_have_value("2")
            use_key("CONSOLE_VIEWER_KEY")
            expect(page.get_by_label("Idempotency key")).to_have_value("")
            click("Load record", "Record loaded.")
            click("Update", "This key does not have permission for that action.")
            page.once("dialog", lambda dialog: dialog.accept())
            click("Delete", "This key does not have permission for that action.")
            use_key("CONSOLE_OTHER_KEY")
            click("Load record", "No matching record or enabled feature.")
            use_key("CONSOLE_OPERATOR_KEY")
            click("Check usage", "Tenant usage loaded.")
            expect(page.locator("#result")).to_contain_text('"units": 1')
            # Corrupt an actual success response in transit. It must never become usable state.
            def corrupt(route):
                response = route.fetch()
                assert response.status == 200
                route.fulfill(response=response, body='{"version":2}')

            page.route("**/state/browser-job", corrupt, times=1)
            click("Load record", "Unexpected server response. Reload before retrying.")
            expect(page.get_by_label("Expected version")).to_have_value("")
            click("Delete", "Load or enter the current version first.")
            click("Load record", "Record loaded.")
            page.once("dialog", lambda dialog: dialog.dismiss())
            click("Delete", "Record loaded.")
            page.once("dialog", lambda dialog: dialog.accept())
            click("Delete", "Record deleted.")
            expect(page.get_by_label("Expected version")).to_have_value("")
            click("Load record", "No matching record or enabled feature.")
            page.get_by_label("Record ID").fill("quota-denied")
            page.get_by_label("Idempotency key").fill("browser-next")
            click("Create", "The tenant quota is missing or exhausted.")
            click("Clear session", "Session cleared.")
            expect(page.get_by_label("API key")).to_have_value("")
            expect(page.locator("#result")).to_be_hidden()
            assert page.evaluate("localStorage.length + sessionStorage.length") == 0
            assert not page.context.cookies()
    print("Browser console passed authentication, tenant scope, CRUD, replay, and quota checks.")


if __name__ == "__main__":
    check_console()
