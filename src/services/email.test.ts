import { describe, expect, it, vi } from 'vitest';
import { buildRegistrationVerificationResponse, generateNumericVerificationCode, sendOrganizationInvite } from './email';

describe('organization invite email', () => {
    it('sends an invitation through the configured Cloudflare Email binding', async () => {
        const send = vi.fn().mockResolvedValue(undefined);
        const inviteUrl = 'https://vault.example.com/#/accept-organization?token=test-token';

        await sendOrganizationInvite({
            EMAIL: { send } as unknown as SendEmail,
            EMAIL_MODE: 'cloudflare',
            EMAIL_FROM: 'Bitwarden <no-reply@example.com>',
        }, 'USER@example.com', 'Acme Org', inviteUrl);

        expect(send).toHaveBeenCalledWith(expect.objectContaining({
            to: 'user@example.com',
            from: { email: 'no-reply@example.com', name: 'Bitwarden' },
            subject: expect.stringContaining('Acme Org'),
            text: expect.stringContaining(inviteUrl),
            html: expect.stringContaining(inviteUrl),
        }));
    });
});

describe('registration verification response', () => {
    const result = { token: 'test-token', expiresAt: '2026-01-01T00:00:00.000Z' };

    it('returns a plain string token when dev token echo is enabled, matching the Web Vault contract', () => {
        // 官方 Web Vault 仅在响应为字符串时直接跳转 /finish-signup；
        // 对象响应会进入“查收邮件”页面，而开发模式没有真实邮件投递。
        expect(buildRegistrationVerificationResponse({ EMAIL_RETURN_TOKENS: 'true' }, result)).toBe('test-token');
    });

    it('returns an empty object when dev token echo is disabled', () => {
        expect(buildRegistrationVerificationResponse({}, result)).toEqual({});
        expect(buildRegistrationVerificationResponse({ EMAIL_RETURN_TOKENS: 'false' }, result)).toEqual({});
    });
});

describe('generateNumericVerificationCode', () => {
    it('always returns a 6-digit numeric string that fits iOS number-pad input', () => {
        for (let i = 0; i < 200; i++) {
            const code = generateNumericVerificationCode();
            expect(code).toMatch(/^\d{6}$/);
        }
    });

    it('respects custom length', () => {
        expect(generateNumericVerificationCode(4)).toMatch(/^\d{4}$/);
    });
});
