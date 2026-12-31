/* cores/common/sw/link.ld -- 平台统一受保护 1 MB SRAM 链接脚本
 *
 * 平台统一 1 MB SRAM（0x0010_0000 ~ 0x001F_FFFF，共 0x10_0000 B）逻辑分区与 Cache/PMA 契约：
 *   - 0x0010_0000 ~ 0x0012_FFFF (192 kB): 程序区 ram（.vectors/.text/.rodata/.data/.bss）【可缓存】
 *   - 0x0013_0000 ~ 0x0013_7FFF ( 32 kB): 栈区 stack（_stack_start = 0x0013_8000，跨核同地址零偏差）【可缓存】
 *   - 0x0014_0000 ~ 0x0017_FFFF (256 kB): 外部测试输入加载预留区（--load-data）【可缓存；以上三段合为完整 512 kB 对齐区 addr[31:19]==13'h0002】
 *   - 0x0018_0000 ~ 0x001F_FFFF (512 kB): 宿主机内存结果区与签名导出区（--dump-mem）【Write-Back D-Cache 核建议设为非缓存/写穿，或在 core.yaml 声明 policy: wb 由平台自动经 0xF002_0010/0xF002_0014 非缓存镜像同步】
 */
OUTPUT_ARCH(riscv)

MEMORY
{
    ram   (rwx) : ORIGIN = 0x00100000, LENGTH = 0x30000 /* 192 kB（位于 1 MB 统一 SRAM 头部） */
    stack (rw)  : ORIGIN = 0x00130000, LENGTH = 0x8000  /* 32 kB（栈顶 0x0013_8000） */
}

_min_stack   = 0x2000;
_stack_len   = LENGTH(stack);
_stack_start = ORIGIN(stack) + LENGTH(stack);

_entry_point = _vectors_start + 0x80;
ENTRY(_entry_point)

tohost   = 0xF0020008;
fromhost = _stack_start + 0x10;

SECTIONS
{
    .vectors :
    {
        . = ALIGN(4);
        _vectors_start = .;
        KEEP(*(.vectors))
        _vectors_end = .;
    } > ram

    .text :
    {
        . = ALIGN(4);
        *(.text)
        *(.text.*)
    } > ram

    .rodata :
    {
        . = ALIGN(4);
        *(.srodata)
        *(.srodata.*)
        *(.rodata)
        *(.rodata.*)
    } > ram

    .data :
    {
        . = ALIGN(4);
        *(.sdata)
        *(.sdata.*)
        *(.data)
        *(.data.*)
    } > ram

    .bss :
    {
        . = ALIGN(4);
        _bss_start = .;
        *(.sbss)
        *(.sbss.*)
        *(.bss)
        *(.bss.*)
        *(COMMON)
        . = ALIGN(4);
        _bss_end = .;
    } > ram

    .stack (NOLOAD) :
    {
        . = ALIGN(4);
        . = . + _min_stack;
        . = ALIGN(4);
        stack = .;
        _stack = .;
    } > stack
}
