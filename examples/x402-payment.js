"use strict";

/**
 * kong-plugin-x402 — Turn any API into a paid API.
 *
 * This Kong Gateway plugin adds x402 payment gating to any route or service.
 * Configure a price, token, and chain per route — the plugin handles payment
 * verification via Spraay Protocol's x402 gateway.
 *
 * Flow:
 *   Client → Kong (x402 plugin) → Upstream API
 *     ├─ No payment header   → 402 + payment requirements JSON
 *     ├─ Valid payment        → forward request + add verification headers
 *     └─ Invalid/expired      → 402 + error details
 *
 * @see https://gateway.spraay.app
 * @see https://docs.spraay.app
 */

const http = require("http");
const https = require("https");

class X402PaymentPlugin {
  constructor(config) {
    this.config = config;
  }

  /**
   * Access phase — runs after routing, before upstream request.
   * This is where we gate the request on payment.
   */
  async access(kong) {
    // Check for x402 payment header
    let paymentHeader;
    try {
      paymentHeader =
        (await kong.request.getHeader("X-PAYMENT")) ||
        (await kong.request.getHeader("X-402-RECEIPT"));
    } catch (e) {
      paymentHeader = null;
    }

    // No payment → return 402 with payment requirements
    if (!paymentHeader) {
      return kong.response.exit(402, {
        error: "payment_required",
        message: "This endpoint requires x402 payment.",
        protocol: "x402",
        requirements: {
          price: this.config.price,
          token: this.config.token,
          chain: this.config.chain,
          facilitator: this.config.facilitator,
          description: this.config.description || "API access",
        },
        gateway: this.config.gateway_url,
        docs: "https://docs.spraay.app",
      });
    }

    // Has payment → verify via Spraay gateway
    try {
      const verification = await this.verifyPayment(paymentHeader);

      if (!verification.valid) {
        return kong.response.exit(402, {
          error: "payment_invalid",
          message: verification.reason || "Payment verification failed.",
          protocol: "x402",
          requirements: {
            price: this.config.price,
            token: this.config.token,
            chain: this.config.chain,
            facilitator: this.config.facilitator,
          },
          gateway: this.config.gateway_url,
        });
      }

      // Payment valid — add verification headers and forward to upstream
      await kong.service.request.setHeader(
        "X-402-Verified",
        "true"
      );
      await kong.service.request.setHeader(
        "X-402-TxHash",
        verification.txHash || ""
      );
      await kong.service.request.setHeader(
        "X-402-Payer",
        verification.payer || ""
      );

      // Log the successful payment
      await kong.log.info(
        `x402 payment verified: ${verification.txHash || "n/a"} ` +
          `from ${verification.payer || "unknown"} ` +
          `for ${this.config.price} ${this.config.token}`
      );
    } catch (err) {
      // Verification service error — configurable behavior
      if (this.config.fail_open) {
        // Let request through but flag it
        await kong.service.request.setHeader("X-402-Verified", "error");
        await kong.log.warn(`x402 verification error (fail_open): ${err}`);
      } else {
        return kong.response.exit(500, {
          error: "payment_verification_error",
          message: "Unable to verify payment. Please try again.",
        });
      }
    }
  }

  /**
   * Verify a payment receipt via the Spraay x402 gateway.
   */
  verifyPayment(paymentHeader) {
    return new Promise((resolve, reject) => {
      const gatewayUrl = new URL(
        "/api/v1/x402/verify",
        this.config.gateway_url
      );

      const postData = JSON.stringify({
        payment: paymentHeader,
        price: this.config.price,
        token: this.config.token,
        chain: this.config.chain,
        facilitator: this.config.facilitator,
      });

      const options = {
        hostname: gatewayUrl.hostname,
        port: gatewayUrl.port || (gatewayUrl.protocol === "https:" ? 443 : 80),
        path: gatewayUrl.pathname,
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(postData),
          "User-Agent": "kong-plugin-x402/1.0.0",
        },
        timeout: parseInt(this.config.verify_timeout_ms) || 5000,
      };

      // Add API key if configured
      if (this.config.api_key) {
        options.headers["X-API-KEY"] = this.config.api_key;
      }

      const client = gatewayUrl.protocol === "https:" ? https : http;

      const req = client.request(options, (res) => {
        let body = "";
        res.on("data", (chunk) => (body += chunk));
        res.on("end", () => {
          try {
            const data = JSON.parse(body);
            resolve({
              valid: res.statusCode === 200 && data.valid === true,
              txHash: data.txHash || data.tx_hash || null,
              payer: data.payer || data.from || null,
              reason: data.reason || data.error || null,
            });
          } catch (e) {
            reject(new Error(`Invalid gateway response: ${body}`));
          }
        });
      });

      req.on("error", reject);
      req.on("timeout", () => {
        req.destroy();
        reject(new Error("Payment verification timed out"));
      });

      req.write(postData);
      req.end();
    });
  }
}

module.exports = {
  Plugin: X402PaymentPlugin,

  Schema: [
    {
      // Price per API call in token units (e.g. "0.01")
      price: {
        type: "string",
        required: true,
      },
    },
    {
      // Token symbol (e.g. "USDC")
      token: {
        type: "string",
        default: "USDC",
      },
    },
    {
      // Blockchain network (e.g. "base")
      chain: {
        type: "string",
        default: "base",
      },
    },
    {
      // Spraay facilitator/fee address
      facilitator: {
        type: "string",
        required: true,
      },
    },
    {
      // Spraay x402 gateway URL for payment verification
      gateway_url: {
        type: "string",
        default: "https://gateway.spraay.app",
      },
    },
    {
      // API key for authenticating with the Spraay gateway
      api_key: {
        type: "string",
        default: "",
      },
    },
    {
      // Timeout for payment verification requests (ms)
      verify_timeout_ms: {
        type: "number",
        default: 5000,
      },
    },
    {
      // Human-readable description of what the payment is for
      description: {
        type: "string",
        default: "API access",
      },
    },
    {
      // If true, allow requests through when verification service is down
      fail_open: {
        type: "boolean",
        default: false,
      },
    },
  ],

  Version: "1.0.0",
  Priority: 900, // Run after auth plugins (1000+) but before rate limiting (901)
};
