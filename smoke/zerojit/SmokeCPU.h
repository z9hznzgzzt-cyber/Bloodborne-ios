#pragma once

/* Returns zero only when AOT and the interpreter complete the same guest call. */
int smoke_run_cpu(unsigned long long *answer, unsigned long long *fallbacks);
