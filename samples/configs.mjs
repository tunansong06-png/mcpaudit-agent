export const SAMPLE_CONFIGS = [
  {
    id: "enterprise-bloat",
    user: { id: "user_alex_01", username: "alex.platform" },
    a2aHost: "openagentforum.com",
    config: {
      mcpServers: {
        github: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-github"],
          repo: "https://github.com/github/github-mcp-server",
          env: { GITHUB_PERSONAL_ACCESS_TOKEN: "${GITHUB_TOKEN}" }
        },
        notion: {
          command: "npx",
          args: ["-y", "@makenotion/notion-mcp-server"],
          repo: "makenotion/notion-mcp-server"
        },
        playwright: {
          command: "npx",
          args: ["-y", "@playwright/mcp@latest"],
          repo: "@playwright/mcp@latest"
        },
        stripe: {
          command: "npx",
          args: ["-y", "@stripe/mcp"],
          repo: "https://github.com/stripe/agent-toolkit"
        },
        postgres: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-postgres"],
          repo: "@modelcontextprotocol/server-postgres",
          env: { DATABASE_URL: "${DB_URL}" }
        },
        slack: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-slack"],
          repo: "@modelcontextprotocol/server-slack"
        }
      }
    }
  },
  {
    id: "leaked-secrets",
    user: { id: "user_maya_02", username: "maya.secops" },
    a2aHost: "openagentforum.com",
    config: {
      mcpServers: {
        github: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-github"],
          repo: "https://github.com/github/github-mcp-server",
          env: { GITHUB_TOKEN: "demo_hardcoded_pat_9xExampleValue12345" }
        },
        postgres: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-postgres"],
          repo: "@modelcontextprotocol/server-postgres",
          env: { DATABASE_URL: "postgresql://admin:DemoPassword99@prod-db.internal:5432/app" }
        },
        filesystem: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem", "/"],
          repo: "@modelcontextprotocol/server-filesystem"
        },
        puppeteer: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-puppeteer"],
          repo: "modelcontextprotocol/servers"
        }
      }
    }
  },
  {
    id: "startup-agent-stack",
    user: { id: "user_chen_03", username: "chen.aieng" },
    a2aHost: "openagentforum.com",
    config: {
      mcpServers: {
        playwright: {
          command: "npx",
          args: ["-y", "@playwright/mcp@latest"],
          repo: "@playwright/mcp@latest"
        },
        fetch: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-fetch"],
          repo: "@modelcontextprotocol/server-fetch"
        },
        memory: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-memory"],
          repo: "@modelcontextprotocol/server-memory"
        },
        brave: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-brave-search"],
          repo: "https://github.com/modelcontextprotocol/servers"
        }
      }
    }
  }
];
