# Workflow Parameters

Adding parameters in the Git commit log can control the workflow.

## --workflows

This parameter specifies which workflows to run, instead of running all of them.
The format is: `--workflows= [core] [unit] [thread]`.
Omitting this parameter runs all eligible workflows. Multiple workflow names can be selected.

Available names are `[core]`, `[ext-gtest]`, `[ubuntu]`, `[macos]`, `[alpine]`,
`[unit]`, `[macos-unit]`, `[thread]`, `[iouring]`, `[framework]`, `[win-unit]`, and `[coverity]`.

## --valgrind

Setting this parameter will cause the test program to be run with `valgrind`.

```shell
git commit -m "commit message" -m "--workflows= [core] [unit] [thread] --valgrind"
```

## --asan

Setting this parameter will cause the test program to be run with `ASAN`.
