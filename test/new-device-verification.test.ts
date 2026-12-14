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

    it('accepts the code submitted with the iOS lowercase field name newdeviceotp and completes login', async () => {
        // 预置一个已知 6 位验证码（库中只存哈希），模拟刚通过邮件收到的码
        const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('123456'));
        const tokenHash = btoa(String.fromCharCode(...new Uint8Array(digest))); // 与服务端 sha256() 一致的 base64
        await env.DB.prepare(`
            INSERT INTO verification_tokens
                (id, user_id, email, type, token_hash, expires_at, used_at, creation_date)
            VALUES (?, ?, ?, 'new_device', ?, '2099-01-01T00:00:00.000Z', NULL, ?)
        `).bind('ndv-otp-token-row', 'ndv-test-user', email, tokenHash, now).run();

        const form = new URLSearchParams({
            grant_type: 'password',
            client_id: 'mobile',
            scope: 'api offline_access',
            username: email,
            password: 'ndv-password-hash',
            deviceType: '10',
            deviceIdentifier: 'ndv-new-ios-device-id',
            deviceName: 'iPhone NDV test',
            // iOS IdentityTokenRequestModel 实际发送的字段名就是全小写 newdeviceotp
            newdeviceotp: '123456',
        });

        const response = await SELF.fetch('https://example.com/identity/connect/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: form,
        });

        expect(response.status).toBe(200);
        const body = await response.json() as { access_token?: string; error?: string };
        expect(body.error).toBeUndefined();
        expect(body.access_token).toBeTruthy();
    });
});
