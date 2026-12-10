#ifndef LP_ENGINE_H
#define LP_ENGINE_H
char *LPStart(const char *config);
char *LPConfigure(const char *config);
void LPStop(void);
char *LPStatus(void);
char *LPLiveStatus(void);
char *LPKeys(void);
char *LPTraffic(const char *path);
char *LPTestDNS(const char *config);
char *LPClearTraffic(const char *path, const char *clientKey);
char *LPPruneTraffic(const char *path, const char *keepKeysJSON);
void LPFlushDNS(void);
void LPSetMemoryLimit(long long bytes);
void LPFree(char *value);
#endif
