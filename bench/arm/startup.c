// Minimal Cortex-M startup for QEMU mps2-an386 with semihosting output.
#include <stdint.h>
extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack;
extern void initialise_monitor_handles(void);
int main(void);
void Reset_Handler(void);
void Default_Handler(void) { for (;;) {} }
__attribute__((section(".isr_vector"), used))
const void *vectors[16] = {&_estack, Reset_Handler, Default_Handler, Default_Handler, Default_Handler,
                           Default_Handler, Default_Handler, 0, 0, 0, 0, Default_Handler, Default_Handler, 0,
                           Default_Handler, Default_Handler};
static void semihost_exit(int code) {
    register int r0 __asm__("r0") = 0x18;  // SYS_EXIT
    register int r1 __asm__("r1") = code == 0 ? 0x20026 : 0x20024;
    __asm__ volatile("bkpt 0xAB" : : "r"(r0), "r"(r1));
}
void Reset_Handler(void) {
    uint32_t *s = &_sidata, *d = &_sdata;
    while (d < &_edata) *d++ = *s++;
    for (d = &_sbss; d < &_ebss;) *d++ = 0;
    initialise_monitor_handles();
    semihost_exit(main());
    for (;;) {}
}
