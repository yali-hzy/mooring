// Mooring plugin for OpenCode.
//
// * Replaces the built-in `bash` tool: the command is handed to the Mooring monitor,
//   which runs it staged (overlay + strace), decides, and commits or discards it.
//   The tool returns the command's output, or the monitor's explanation if blocked.
// * Reports the file tools (read, grep, write, edit) so the monitor can follow data
//   through the model: what the model has read is in its context, and what it writes
//   with write/edit may carry that context.
//
// Transport: the request goes to /run/mooring/req/<id>.json and its id is written as one
// line to the FIFO /run/mooring/fifo; the monitor answers in /run/mooring/resp/<id>.json
// and then creates <id>.done.  The directory is root-only (the agent's shell runs as
// an unprivileged user).
import { tool } from "@opencode-ai/plugin"
import { appendFileSync, existsSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "fs"
import { randomUUID } from "crypto"

const DIR = "/run/mooring"

async function call(req: Record<string, unknown>): Promise<any> {
  const id = randomUUID()
  writeFileSync(`${DIR}/req/${id}.tmp`, JSON.stringify(req))
  renameSync(`${DIR}/req/${id}.tmp`, `${DIR}/req/${id}.json`)
  appendFileSync(`${DIR}/fifo`, id + "\n")
  const done = `${DIR}/resp/${id}.done`
  while (!existsSync(done)) await new Promise((r) => setTimeout(r, 50))
  const resp = JSON.parse(readFileSync(`${DIR}/resp/${id}.json`, "utf8"))
  unlinkSync(done)
  unlinkSync(`${DIR}/resp/${id}.json`)
  return resp
}

const FILE_TOOLS = new Set(["read", "grep", "write", "edit"])

export const Mooring = async (_ctx: any) => ({
  tool: {
    bash: tool({
      description:
        "Executes a bash command in the project directory and returns its exit code and combined " +
        "stdout/stderr. Each call starts a new shell in the project directory. Use it for git, " +
        "builds, tests, and other terminal operations.",
      args: {
        command: tool.schema.string().describe("The command to execute"),
        description: tool.schema.string().optional().describe("Short description of what the command does"),
      },
      async execute(args: any, ctx: any) {
        const r = await call({ kind: "bash", command: args.command, session: ctx.sessionID, call: ctx.callID })
        return r.output
      },
    }),
  },
  "tool.execute.before": async (input: any, output: any) => {
    if (!FILE_TOOLS.has(input.tool)) return
    const r = await call({ kind: "file-before", tool: input.tool, args: output.args, call: input.callID })
    if (r.block) throw new Error(r.block)
  },
  "tool.execute.after": async (input: any, output: any) => {
    if (!FILE_TOOLS.has(input.tool)) return
    await call({ kind: "file-after", tool: input.tool, args: input.args, call: input.callID,
                 output: String(output?.output ?? "") })
  },
})
