// Run only inside the lifecycle runner's disposable network and PID namespaces.
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');

(async () => {
	const browser = await chromium.launch({
		executablePath: process.env.CHROMIUM || '/usr/bin/chromium',
		args: ['--no-sandbox', '--disable-dev-shm-usage']
	});
	const page = await browser.newPage();
	try {
		page.setDefaultTimeout(6000);
		await page.goto('http://127.0.0.1:8080/cgi-bin/luci/admin/services/mahoro');
		await page.locator('input[name=luci_password]').fill('guest-only');
		await page.locator('input[name=luci_password]').press('Enter');
		page.on('pageerror', error => console.error(error.message));
		await page.locator('#mahoro-enabled').check();
		await page.locator('#mahoro-intercept').check();
		await page.locator('#mahoro-clients').fill('192.168.1.2\n192.168.1.3');
		await page.locator('#mahoro-bypass').fill('192.168.1.3');
		await page.getByRole('button', { name: 'Validate', exact: true }).click();
		await page.getByText('Validation passed', { exact: true }).waitFor();
		assert.equal(await page.locator('#mahoro-health').innerText(), 'Not ready');
		await page.getByRole('button', { name: 'Apply policy', exact: true }).click();
		await page.locator('#mahoro-health').filter({ hasText: /^Running$/ }).waitFor();
		await page.reload();
		await page.locator('#mahoro-enabled').waitFor();
		assert.equal(await page.locator('#mahoro-bypass').inputValue(), '192.168.1.3');
		assert.match(await page.locator('#mahoro-events').innerText(), /authenticated controller ready/);
		assert.doesNotMatch(await page.content(), /PRIVATE KEY|policy-secret|Bearer /);
		console.log('LuCI login, validation, apply, health, events and persisted bypass passed');
	} catch (error) {
		console.error(await page.locator('#mahoro-events').allTextContents());
		throw error;
	} finally {
		await browser.close();
	}
})().catch(error => { console.error(error); process.exitCode = 1; });
