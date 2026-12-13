%module pm3
%{
/* Include the header in the wrapper code */
#include "pm3.h"
#include "comms.h"
%}

/* Strip "pm3_" from API functions for SWIG */
%rename("%(strip:[pm3_])s") "";
%feature("immutable","1") pm3_current_dev;

#ifdef PYWRAP
    #include <Python.h>
    %typemap(default) bool capture {
        $1 = Py_True;
    }
    %typemap(default) bool quiet {
        $1 = Py_True;
    }
#endif
%include "exception.i"

/* console_stream(): take a callable for (cb, ctx) */
#ifdef SWIGPYTHON
%{
static void pm3_py_output_cb(const char *text, void *ctx) {
    // may run on the comms thread
    PyGILState_STATE gstate = PyGILState_Ensure();
    PyObject *s = PyUnicode_DecodeUTF8(text, strlen(text), "replace");
    PyObject *res = NULL;
    if (s != NULL) {
        res = PyObject_CallFunctionObjArgs((PyObject *)ctx, s, NULL);
        Py_DECREF(s);
    }
    if (res == NULL) {
        PyErr_WriteUnraisable((PyObject *)ctx);
    }
    Py_XDECREF(res);
    PyGILState_Release(gstate);
}
%}
%typemap(in) (pm3_output_cb_t cb, void *ctx) {
    if (!PyCallable_Check($input)) {
        SWIG_exception_fail(SWIG_TypeError, "callback must be callable");
    }
    $1 = pm3_py_output_cb;
    $2 = $input;
}
/* let the comms thread take the GIL for the callback */
%exception console_stream {
    Py_BEGIN_ALLOW_THREADS
    $action
    Py_END_ALLOW_THREADS
}
#endif
#ifdef SWIGLUA
%{
typedef struct {
    lua_State *L;
    int idx;
} pm3_lua_output_t;

static void pm3_lua_output_cb(const char *text, void *ctx) {
    pm3_lua_output_t *o = (pm3_lua_output_t *)ctx;
    // the function stays on the caller's stack for the whole call
    lua_pushvalue(o->L, o->idx);
    lua_pushstring(o->L, text);
    if (lua_pcall(o->L, 1, 0, 0) != LUA_OK) {
        fprintf(stderr, "console_stream callback: %s\n", lua_tostring(o->L, -1));
        lua_pop(o->L, 1);
    }
}
%}
%typemap(in) (pm3_output_cb_t cb, void *ctx) (pm3_lua_output_t luaout) {
    luaL_checktype(L, $input, LUA_TFUNCTION);
    luaout.L = L;
    luaout.idx = $input;
    $1 = pm3_lua_output_cb;
    $2 = &luaout;
}
#endif

/* Raise instead of wrapping a NULL device */
%exception pm3() {
    $action
    if (result == NULL) {
        SWIG_exception(SWIG_IOError, "no Proxmark3 device is open");
    }
}
%exception pm3(char *port) {
    $action
    if (result == NULL) {
        SWIG_exception(SWIG_IOError, "cannot open the Proxmark3 port");
    }
}

typedef struct {
    %extend {
        pm3() {
//            printf("SWIG pm3 constructor, get current pm3\n");
            pm3_device_t * p = pm3_get_current_dev();
            if (p == NULL) {
                return NULL;
            }
            p->script_embedded = 1;
            return p;
        }
        pm3(char *port) {
//            printf("SWIG pm3 constructor with port, open pm3\n");
            pm3_device_t * p = pm3_open(port);
            if (p == NULL) {
                return NULL;
            }
            p->script_embedded = 0;
            return p;
        }
        ~pm3() {
            if ($self->script_embedded) {
//                printf("SWIG pm3 destructor, nothing to do\n");
            } else {
//                printf("SWIG pm3 destructor, close pm3\n");
                pm3_close($self);
            }
        }
        int console(char *cmd, bool capture = true, bool quiet = true);
        int console_stream(const char *cmd, pm3_output_cb_t cb, void *ctx, bool quiet = true);
        char const * const name;
        char const * const grabbed_output;
    }
} pm3;
//%nodefaultctor device;
//%nodefaultdtor device;
/* Parse the header file to generate wrappers */
