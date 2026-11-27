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
void LPFree(char *value);
#endif
