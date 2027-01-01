-- Local-stdio SEPolicy LSP for Neovim 0.8+. No plugin required: source this from init.lua with
-- dofile(), or place it under a runtime plugin/ directory. The server is spawned over stdio via
-- sep-local.sh, so neither websocat nor the GUI PATH is involved.
--
-- The launcher is resolved relative to THIS file's location in the checkout (editor/nvim ->
-- lsp/sep-local.sh), so no path needs setting wherever the repo is cloned; SEP_LOCAL overrides.
local this = debug.getinfo(1, "S").source:sub(2)
local root = vim.fs.dirname(vim.fs.dirname(vim.fs.dirname(this)))
local launcher = vim.env.SEP_LOCAL or (root .. "/lsp/sep-local.sh")

-- .cil and .te are not stock filetypes; registering them is what makes the FileType event fire, and
-- is the direct remedy for an editor reporting no language server for the document type.
vim.filetype.add({ extension = { cil = "cil", te = "te" } })

vim.api.nvim_create_autocmd("FileType", {
  pattern = { "cil", "te" },
  callback = function(args)
    vim.lsp.start({
      name = "sepolicy",
      -- Invoked via bash so the launcher runs whether or not the checkout carried the exec bit (a
      -- Forgejo API commit stores files 0644, so a fresh clone's sep-local.sh is not executable).
      cmd = { "bash", launcher },
      root_dir = vim.fs.dirname(args.file),
    })
  end,
})
