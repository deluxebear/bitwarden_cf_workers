import { env, SELF } from 'cloudflare:test';
import { beforeAll, describe, expect, it } from 'vitest';

const now = '2026-07-10T00:00:00.000Z';
const email = 'ndv-user@example.com';

describe('new device verification response contract', () => {
    beforeAll(async () => {
        await env.DB.prepare(`
            INSERT INTO users
                (id, name, email, email_verified, master_password, security_stamp,
                 account_revision_date, key, public_key, private_key, kdf,
                 kdf_iterations, api_key, creation_date, revision_date)
            VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, 0, 600000, ?, ?, ?)
            ON CONFLICT(email) DO NOTHING
        `).bind(
            'ndv-test-user', 'NDV test', email,
            'ndv-password-hash', 'ndv-stamp',
            now, '2.ndv-key', 'ndv-public', '2.ndv-private', 'ndv-api-key', now, now,
        ).run();
    });

    it('returns device_error so iOS shows the verification code prompt, while keeping ErrorModel.Message for Web/Android', async () => {
        const form = new URLSearchParams({
            grant_type: 'password',
            client_id: 'mobile',
            scope: 'api offline_access',
            username: email,
            password: 'ndv-password-hash',
            deviceType: '10',
            deviceIdentifier: 'ndv-new-ios-device-id',
            deviceName: 'iPhone NDV test',
        });

        const response = await SELF.fetch('https://example.com/identity/connect/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: form,
        });

        expect(response.status).toBe(400);
        const body = await response.json() as {
            error: string;
            error_description: string;
            ErrorModel: { Message: string; Object: string };
        };
        // iOS (IdentityTokenRequest.validate) 仅在 error=="device_error" 时弹出验证窗口
        expect(body.error).toBe('device_error');
        expect(body.error_description).toBe('New device verification required');
        // Web/Android (ApiService / GetTokenResponseJson) 按 ErrorModel.Message 精确匹配
        expect(body.ErrorModel.Message).toBe('new device verification required');
    });
});
